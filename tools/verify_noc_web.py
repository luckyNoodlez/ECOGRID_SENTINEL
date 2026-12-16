#!/usr/bin/env python3
"""
EcoGrid Sentinel v2.0 - headless browser verification of 6_noc-web/ (Course 6).

Drives a Chromium browser (Microsoft Edge or Google Chrome) over the DevTools protocol with nothing but
the Python standard library (a minimal RFC 6455 WebSocket client is included), and for every page x
viewport (375 px, 1280 px) x theme (light, dark):
  * injects axe-core and fails on any WCAG 2.0/2.1/2.2 A/AA violation (plus best-practice rules),
  * fails on any console error/warning, uncaught exception, CSP violation or horizontal overflow,
then exercises the behaviour once per mode: the 4 Chaos Engineering triggers, every (i) trade-off
modal (open, axe with the dialog open, Escape closes it, focus returns), the Edge SIS interlock test,
reservation validation + submission, and the in-browser golden-vector self-test.

Modes:
  --base file      open the pages from file:// (offline Digital Twin)
  --base http://localhost:8443   open the pages served by the Java gateway (live SSE, strict CSP)

Usage:
  python tools/verify_noc_web.py --axe path/to/axe.min.js [--base file|URL] [--browser path] [--json out.json]
Exit code 0 only when every check passes.
"""
import argparse
import base64
import json
import os
import pathlib
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB = ROOT / "6_noc-web"
PAGES = ["index.html", "zones.html", "reserve.html", "architecture.html"]
AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]
# The only console line allowed is the browser's own network note for the deliberate, failed probe of
# the gateway health endpoint when the site runs offline from file:// (it is not a script error).
EXPECTED_OFFLINE_PROBE = ("localhost:8443/api/health", "ERR_CONNECTION_REFUSED")


# ============================================================================================ WebSocket
class WebSocket:
    def __init__(self, url):
        assert url.startswith("ws://")
        hostport, path = url[5:].split("/", 1)
        host, port = hostport.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=60)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("websocket handshake failed")
            resp += chunk
        head, self.buf = resp.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise ConnectionError(head.decode(errors="replace"))

    def send(self, text):
        data = text.encode()
        hdr = bytearray([0x81])
        n = len(data)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", n)
        mask = os.urandom(4)
        hdr += mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data)) if n < 4096 else _mask_fast(data, mask)
        self.sock.sendall(bytes(hdr) + masked)

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("websocket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self):
        parts = []
        while True:
            b0, b1 = self._read(2)
            op, fin = b0 & 0x0F, b0 & 0x80
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            payload = self._read(n)
            if op == 0x8:
                raise ConnectionError("websocket closed by peer")
            if op == 0x9:      # ping -> ignore (Chrome does not ping)
                continue
            parts.append(payload)
            if fin:
                return b"".join(parts).decode()


def _mask_fast(data, mask):
    reps = (mask * (len(data) // 4 + 1))[: len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(reps, "big")).to_bytes(len(data), "big")


# ============================================================================================ CDP
class Browser:
    def __init__(self, exe):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        self.profile = tempfile.mkdtemp(prefix="eg-noc-")
        # CI on Ubuntu 24.04 forbids the unprivileged user namespaces Chrome's sandbox needs (AppArmor)
        extra = ["--no-sandbox"] if sys.platform.startswith("linux") and os.environ.get("CI") else []
        self.proc = subprocess.Popen([exe, "--headless=new", *extra, f"--remote-debugging-port={self.port}", f"--user-data-dir={self.profile}",
                                      "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-extensions",
                                      "--disable-features=msEdgeSidebarV2,Translate", "--window-size=1280,900", "about:blank"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 30
        while True:
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json/list", timeout=2))
                page = [t for t in tabs if t.get("type") == "page"]
                if page:
                    break
            except OSError:
                pass
            if time.time() > deadline:
                raise RuntimeError("browser did not start")
            time.sleep(0.3)
        self.ws = WebSocket(page[0]["webSocketDebuggerUrl"])
        self.next_id = 0
        self.events = []
        self.expected = []   # (substring, reason) of network lines a test step provokes on purpose
        for domain in ("Page", "Runtime", "Log"):
            self.call(f"{domain}.enable")
        self.call("Emulation.setFocusEmulationEnabled", {"enabled": True})   # headless: keep the page focused for Tab

    def call(self, method, params=None, timeout=60):
        self.next_id += 1
        mid = self.next_id
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            if "method" in msg:
                self.events.append(msg)
        raise TimeoutError(method)

    def pump(self, seconds):
        """Lets the page run for a while, collecting events."""
        end = time.time() + seconds
        self.ws.sock.settimeout(0.2)
        try:
            while time.time() < end:
                try:
                    msg = json.loads(self.ws.recv())
                    if "method" in msg:
                        self.events.append(msg)
                except (socket.timeout, TimeoutError):
                    pass
        finally:
            self.ws.sock.settimeout(60)

    def eval(self, expr, await_promise=False, timeout=60):
        r = self.call("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": await_promise}, timeout=timeout)
        if "exceptionDetails" in r:
            raise RuntimeError("evaluate failed: " + json.dumps(r["exceptionDetails"])[:600])
        return r.get("result", {}).get("value")

    def navigate(self, url, settle=2.5):
        self.events = [e for e in self.events if e["method"] != "Page.loadEventFired"]
        self.call("Page.navigate", {"url": url})
        deadline = time.time() + 30
        while not any(e["method"] == "Page.loadEventFired" for e in self.events):
            self.pump(0.3)
            if time.time() > deadline:
                raise TimeoutError("load " + url)
        self.pump(settle)

    def key(self, key, code, vk, modifiers=0):
        for t in ("keyDown", "keyUp"):
            self.call("Input.dispatchKeyEvent", {"type": t, "key": key, "code": code, "windowsVirtualKeyCode": vk,
                                                 "modifiers": modifiers})

    def problems(self, allow_probe):
        """Console errors / warnings / exceptions since the last call; returns (bad, tolerated)."""
        bad, ok = [], []
        for e in self.events:
            m, p = e["method"], e.get("params", {})
            if m == "Runtime.exceptionThrown":
                d = p.get("exceptionDetails", {})
                bad.append("exception: " + (d.get("exception", {}).get("description") or d.get("text", ""))[:300])
            elif m == "Runtime.consoleAPICalled" and p.get("type") in ("error", "warning", "assert"):
                bad.append("console." + p["type"] + ": " + " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))[:300])
            elif m == "Log.entryAdded" and p["entry"]["level"] in ("error", "warning"):
                ent = p["entry"]
                text = f"{ent.get('source')}: {ent.get('text', '')} {ent.get('url', '')}"
                if allow_probe and ent.get("source") == "network" and all(x in text for x in EXPECTED_OFFLINE_PROBE):
                    ok.append(text[:200])
                elif ent.get("source") == "network" and any(sub in text for sub, _ in self.expected):
                    ok.append(text[:200] + " [provoked on purpose: " + [r for sub, r in self.expected if sub in text][0] + "]")
                else:
                    bad.append(text[:300])
        self.events = []
        return bad, ok

    def close(self):
        try:
            self.call("Browser.close", timeout=5)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.profile, ignore_errors=True)


# ============================================================================================ checks
def find_browser(explicit):
    cands = [explicit] if explicit else []
    cands += [os.environ.get("CHROME_PATH"),
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              "/opt/pw-browsers/chromium", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome",
              "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    for c in cands:
        if c and pathlib.Path(c).exists():
            return c
    for name in ("msedge", "chromium", "chromium-browser", "google-chrome", "chrome"):
        p = shutil.which(name)
        if p:
            return p
    return None


def run_axe(br, axe_src, context="document"):
    if not br.eval("typeof window.axe === 'object'"):
        br.eval(axe_src)
    res = br.eval("axe.run(" + context + ", {runOnly: {type: 'tag', values: " + json.dumps(AXE_TAGS) + "}, resultTypes: ['violations'], preload: false})"
                  ".then(r => r.violations.map(v => ({id: v.id, impact: v.impact, help: v.help, n: v.nodes.length,"
                  " targets: v.nodes.slice(0, 3).map(n => n.target.join(' '))})))", await_promise=True, timeout=120)
    return res or []


def page_url(base, page):
    if base == "file":
        return (WEB / page).resolve().as_uri()
    return base.rstrip("/") + "/" + page


def wait_for(br, expr, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if br.eval(expr):
            return True
        br.pump(0.5)
    return False


def behaviour(br, base, axe_src, report):
    """Exercises chaos triggers, modals, SIS tests, the reservation form and the codec self-test."""
    live = base != "file"
    want_mode = "live" if live else "twin"
    checks = report["behaviour"]

    def check(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    # ---------------- overview: chaos bar
    br.navigate(page_url(base, "index.html"), settle=4)
    mode = br.eval("document.getElementById('mode-badge').getAttribute('data-mode')")
    check("data source is " + want_mode, mode == want_mode, mode)
    check("KPIs populated", wait_for(br, "Number(document.getElementById('kpi-nodes').textContent) >= 10", 15),
          br.eval("document.getElementById('kpi-nodes').textContent + ' RTUs online, solar ' + document.getElementById('kpi-solar').textContent + ' kW'"))

    br.eval("document.getElementById('chaos-dust').click()")
    check("chaos #1 dust storm on", wait_for(br, "document.getElementById('chaos-dust').getAttribute('aria-pressed') === 'true'", 15),
          br.eval("document.getElementById('chaos-log').textContent"))
    check("dust storm drives filtration CRITICAL", wait_for(br, "/Boost/.test(document.getElementById('kpi-filter-state').textContent)", 15),
          br.eval("document.getElementById('kpi-filter-note').textContent"))
    br.eval("document.getElementById('chaos-dust').click()")
    wait_for(br, "document.getElementById('chaos-dust').getAttribute('aria-pressed') === 'false'", 15)

    br.eval("(function(){var r=document.getElementById('chaos-ber'); r.value='3'; r.dispatchEvent(new Event('input')); document.getElementById('chaos-ber-apply').click();})()")
    ok = wait_for(br, "/Set 3\\.0 %/.test(document.getElementById('chaos-ber-state').textContent)", 20)
    br.pump(4)
    check("chaos #2 BER set to 3.0 %", ok, br.eval("document.getElementById('chaos-ber-state').textContent"))
    br.eval("(function(){var r=document.getElementById('chaos-ber'); r.value='1.5'; r.dispatchEvent(new Event('input')); document.getElementById('chaos-ber-apply').click();})()")
    ok = wait_for(br, "/Set 1\\.5 %/.test(document.getElementById('chaos-ber-state').textContent)", 20)
    if not ok:   # the 3 % channel may eat every ACK; the RTU still applied it, the twin/gateway mirror the request
        br.eval("document.getElementById('chaos-ber-apply').click()")
        ok = wait_for(br, "/Set 1\\.5 %/.test(document.getElementById('chaos-ber-state').textContent)", 20)
    check("chaos #2 BER back to 1.5 %", ok, br.eval("document.getElementById('chaos-log').textContent"))

    br.eval("document.getElementById('chaos-flood').click()")
    check("chaos #3 flood running", wait_for(br, "document.getElementById('chaos-flood').getAttribute('aria-pressed') === 'true'", 15),
          br.eval("document.getElementById('chaos-flood-state').textContent"))
    check("flood shed by token bucket", wait_for(br, "Number(document.getElementById('st-rl').textContent.replace(/,/g,'')) > 1000", 15),
          br.eval("document.getElementById('st-rl').textContent + ' msg/s rate-limited'"))
    check("S3 fuzzing caught by entropy (ANOMALY_FUZZING_SPOOF)",
          wait_for(br, "EcoGridNOC.source.state.anomalies.some(function(a){return a.type === 'ANOMALY_FUZZING_SPOOF' && a.node === 2;})"
                   " && /ANOMALY_FUZZING_SPOOF/.test(document.getElementById('anom-body').textContent)", 60),
          br.eval("(EcoGridNOC.source.state.anomalies.filter(function(a){return a.type === 'ANOMALY_FUZZING_SPOOF';})[0] || {}).detail || 'none'"))
    br.eval("if (document.getElementById('chaos-flood').getAttribute('aria-pressed') === 'true') document.getElementById('chaos-flood').click()")

    br.eval("document.getElementById('chaos-db').click()")
    check("chaos #4 DB blackout on", wait_for(br, "document.getElementById('chaos-db').getAttribute('aria-pressed') === 'true'", 15))
    check("circuit breaker opens and WAL fills",
          wait_for(br, "document.getElementById('br-open').getAttribute('aria-current') === 'true' && Number(document.getElementById('st-wal').textContent.replace(/,/g,'')) > 0", 30),
          br.eval("document.getElementById('chaos-db-state').textContent"))
    br.eval("document.getElementById('chaos-db').click()")
    check("breaker closes and WAL drains after restore",
          wait_for(br, "document.getElementById('br-closed').getAttribute('aria-current') === 'true' && document.getElementById('st-wal').textContent === '0'", 40),
          br.eval("document.getElementById('st-replayed').textContent + ' rows replayed from the WAL'"))

    # ---------------- overview: (i) modals
    keys = br.eval("Array.from(new Set(Array.from(document.querySelectorAll('[data-modal]')).map(b => b.getAttribute('data-modal'))))")
    for k in keys:
        br.eval("window.__opener = document.querySelector('[data-modal=\"" + k + "\"]'); window.__opener.focus(); window.__opener.click()")
        br.pump(0.3)
        opened = br.eval("(function(){var d=document.getElementById('tradeoff-dialog'); return !!(d && d.open && document.getElementById('tradeoff-title').textContent.length > 5 && d.contains(document.activeElement));})()")
        v = run_axe(br, axe_src)
        br.key("Escape", "Escape", 27)
        br.pump(0.3)
        closed = br.eval("!document.getElementById('tradeoff-dialog').open && document.activeElement === window.__opener")
        check(f"modal '{k}' opens, focus inside, 0 axe violations, Escape closes, focus returns", opened and closed and not v,
              json.dumps(v)[:300] if v else "")

    # ---------------- zones: Edge SIS
    br.navigate(page_url(base, "zones.html"), settle=3)
    for test, expect in (("loto", "REJECT_MAINTENANCE_LOTO"), ("dod", "REJECT_BATTERY_DOD_LIMIT"), ("role", "REJECT_UNAUTHORIZED_ROLE"), ("ok", "APPROVED")):
        passed = False
        for _ in range(3):   # an ACK can be lost on the 1.5 % BER channel even after 4 ARQ tries
            br.eval("document.querySelector('[data-sis-test=\"" + test + "\"]').click()")
            wait_for(br, "!document.querySelector('[data-sis-test=\"" + test + "\"]').disabled", 15)
            txt = br.eval("document.getElementById('sis-result').textContent")
            if "test passed" in txt:
                passed = True
                break
        check(f"Edge SIS test '{test}' -> {expect}", passed, txt)
    br.eval("document.querySelector('[data-zone=\"BatteryVault\"]').click()")
    check("zone tabs filter to 4 battery cards", br.eval("Array.from(document.querySelectorAll('.node-card')).filter(c => !c.hidden).length") == 4)
    br.eval("document.querySelector('[data-zone=\"All\"]').click()")

    # ---------------- reserve: validation + submission
    br.navigate(page_url(base, "reserve.html"), settle=2)
    br.eval("document.querySelector('#reserve-form button[type=submit]').click()")
    n_err = br.eval("Number(document.getElementById('error-count').textContent)")
    check("empty submit lists all 6 problems in the error summary", n_err == 6 and br.eval("document.activeElement.id === 'error-summary'"), f"{n_err} problems")
    fill = """(function(node, zone, thr, prio, sms){
      var set = function(id, v){ var el = document.getElementById(id); el.value = v; el.dispatchEvent(new Event('input')); el.dispatchEvent(new Event('change')); };
      set('requester-id', 'UOB-2024-12345'); set('email', 'student.demo@uobabylon.edu.iq');
      set('zone', zone); set('node', node); set('threshold', String(thr)); set('duration', '2');
      document.getElementById('priority-' + prio).click();
      if (sms) document.getElementById('channel-sms').click(); else document.getElementById('channel-dashboard').click();
      document.querySelector('#reserve-form button[type=submit]').click();
    })"""
    br.eval(fill + "('B1', 'BATTERY_VAULT', 90, 'normal', false)")
    br.pump(1)
    check("B1 at 90 % rejected by the 80 % DoD rule", "allows at most 80" in br.eval("document.getElementById('error-list').textContent"),
          br.eval("document.getElementById('error-list').textContent"))
    check("F2 cannot be chosen (LOTO)", br.eval("(function(){var z=document.getElementById('zone'); z.value='FILTRATION_BAY'; z.dispatchEvent(new Event('change'));"
                                                 " var o=Array.from(document.getElementById('node').options).find(o=>o.value==='F2'); return !!(o && o.disabled);})()"))
    # a random solar node and date, so repeated runs against one database do not collide
    node = random.choice(["S1", "S2", "S3", "S4"])
    day = random.randint(0, 14)
    set_date = ("(function(){var d=new Date(Date.now()+%d*86400000); d=new Date(d.getTime()-d.getTimezoneOffset()*60000);"
                " var el=document.getElementById('start-date'); el.value=d.toISOString().slice(0,10); el.dispatchEvent(new Event('input'));})()" % day)
    br.eval(set_date)
    br.eval(fill + "('%s', 'SOLAR_BANK', 30, 'critical', true)" % node)
    ok = wait_for(br, "!document.getElementById('success-box').hidden", 15)
    check("valid booking (%s, 30 %%, critical + SMS) confirmed with a receipt" % node, ok, br.eval("document.getElementById('success-text').textContent"))
    if live:
        check("receipt stored by the gateway database", "PostgreSQL" in br.eval("document.getElementById('success-text').textContent"))
    check("requester ID kept for the next booking (WCAG 3.3.7)", br.eval("document.getElementById('requester-id').value") == "UOB-2024-12345")
    br.expected = [("409 (Conflict)", "EG005 over-booking test")]
    br.eval(set_date)
    br.eval(fill + "('%s', 'SOLAR_BANK', 70, 'normal', false)" % node)
    ok = wait_for(br, "/EG005/.test(document.getElementById('error-list').textContent) && !document.getElementById('error-summary').hidden", 15)
    check("second booking of the same slot (30 % + 70 % > 95 %) refused with EG005" + (" by reserve_resource()" if live else " by the browser rules"), ok,
          br.eval("document.getElementById('error-list').textContent"))
    br.pump(0.5)
    bad, tolerated = br.problems(base == "file")
    report["tolerated"] += tolerated
    report.setdefault("behaviourConsoleEarly", []).extend(bad)
    br.expected = []

    # ---------------- architecture: golden vectors + accordion
    br.navigate(page_url(base, "architecture.html"), settle=1)
    br.eval("document.getElementById('run-selftest').click()")
    wait_for(br, "!!window.__egSelfTest", 20)
    st = br.eval("window.__egSelfTest && {f: window.__egSelfTest.result.framePass, t: window.__egSelfTest.result.frameTotal,"
                 " failed: window.__egSelfTest.result.failed, passed: window.__egSelfTest.result.passed, wc: window.__egSelfTest.webcrypto}")
    check("browser codec passes 15/15 golden frames + NIST", st and st["f"] == 15 and st["t"] == 15 and st["failed"] == 0,
          br.eval("document.getElementById('selftest-summary').textContent"))
    check("pure-JS AES-GCM equals WebCrypto", st and st["wc"] and st["wc"]["equal"], json.dumps(st and st["wc"]))
    br.eval("document.getElementById('expand-all').click()")
    check("WCAG accordion expand all", "12 of 12" in br.eval("document.getElementById('accordion-status').textContent"))

    keyboard_and_live_regions(br, base, check)


# ============================================================================== keyboard + live regions (v2.1 #15)
# Every page must be fully operable from the keyboard in a predictable order, and its live regions must speak
# politely and only when something happened (a region that re-announces a clock every second drowns a screen
# reader). Ids below are the regions each page relies on; they must exist in the static HTML so assistive
# technology registers them before any text is injected.
LIVE_REGIONS = {
    "index.html": ["mode-badge", "chaos-log"],
    "zones.html": ["mode-badge", "sis-result", "zone-status"],
    "reserve.html": ["mode-badge", "form-status"],
    "architecture.html": ["mode-badge", "selftest-summary", "accordion-status"],
}
IDLE_SECONDS = 8
MAX_IDLE_ANNOUNCEMENTS = 2

KB_PROBE = r"""(function () {
  var all = Array.prototype.slice.call(document.querySelectorAll('*'));
  window.__egKey = function (el) { return all.indexOf(el); };
  function visible(el) {
    if (el.closest('[hidden],[inert],dialog:not([open])')) return false;
    if (!el.getClientRects().length) return false;
    var cs = getComputedStyle(el);
    return cs.visibility !== 'hidden' && cs.display !== 'none';
  }
  var sel = 'a[href],button,input,select,textarea,summary,[tabindex],[contenteditable="true"]';
  var radios = {};
  var c = Array.prototype.slice.call(document.querySelectorAll(sel)).filter(function (el) {
    if (el.tabIndex < 0 || el.disabled || el.type === 'hidden' || !visible(el)) return false;
    if (el.tagName === 'SUMMARY' && el.parentElement.firstElementChild !== el) return false;
    return true;
  });
  // a radio group is one tab stop: the checked radio, else the first one
  c = c.filter(function (el) {
    if (el.type !== 'radio') return true;
    var g = el.name, grp = c.filter(function (x) { return x.type === 'radio' && x.name === g; });
    var stop = grp.filter(function (x) { return x.checked; })[0] || grp[0];
    return el === stop;
  });
  return {
    expected: c.map(function (el) { return all.indexOf(el); }),
    labels: c.map(function (el) { return el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + ' "' + (el.getAttribute('aria-label') || el.textContent || el.value || '').trim().replace(/\s+/g, ' ').slice(0, 30) + '"'; }),
    positive: Array.prototype.slice.call(document.querySelectorAll('[tabindex]')).filter(function (el) { return el.tabIndex > 0; }).length
  };
})()"""

KB_ACTIVE = r"""(function () {
  var el = document.activeElement;
  if (!el || el === document.body || el === document.documentElement) return null;
  var r = el.getBoundingClientRect(), cs = getComputedStyle(el);
  var ring = (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0) || (cs.boxShadow && cs.boxShadow !== 'none');
  var pts = [[0.5, 0.5], [0.2, 0.2], [0.8, 0.2], [0.2, 0.8], [0.8, 0.8]], seen = 0;
  pts.forEach(function (p) {
    var x = r.left + r.width * p[0], y = r.top + r.height * p[1];
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return;
    var hit = document.elementFromPoint(x, y);
    if (hit && (el === hit || el.contains(hit) || hit.contains(el) || (el.labels && Array.prototype.some.call(el.labels, function (l) { return l.contains(hit); })))) seen++;
  });
  return { key: window.__egKey(el), fv: el.matches(':focus-visible'), ring: !!ring, visiblePts: seen,
           label: el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') };
})()"""

LIVE_WATCH = r"""(function () {
  var regions = Array.prototype.slice.call(document.querySelectorAll('[aria-live],[role=status],[role=alert],[role=log]'))
    .filter(function (el) { return el.getAttribute('aria-live') !== 'off'; });
  window.__egLive = regions.map(function (el) { return { id: el.id || el.className, last: el.textContent, n: 0,
    live: el.getAttribute('aria-live') || (el.getAttribute('role') === 'alert' ? 'assertive' : 'polite') }; });
  regions.forEach(function (el, i) {
    new MutationObserver(function () {
      var t = el.textContent, w = window.__egLive[i];
      if (t.trim() && t !== w.last) w.n++;
      w.last = t;
    }).observe(el, { childList: true, characterData: true, subtree: true });
  });
  return regions.length;
})()"""


def keyboard_and_live_regions(br, base, check):
    for page in PAGES:
        # ---- live regions declared in the static markup, polite, never assertive
        html = (WEB / page).read_text(encoding="utf-8")
        missing = []
        for rid in LIVE_REGIONS[page]:
            i = html.find(f'id="{rid}"')
            tag = html[html.rfind("<", 0, i):html.find(">", i)] if i >= 0 else ""
            if not tag or not ('role="status"' in tag or 'aria-live="polite"' in tag):
                missing.append(rid)
        assertive = html.count('aria-live="assertive"')
        check(f"{page}: live regions in static HTML, polite ({len(LIVE_REGIONS[page])})", not missing and assertive == 0,
              f"missing/not polite: {missing}" if missing else f"{assertive} assertive" if assertive else ", ".join(LIVE_REGIONS[page]))

        # ---- idle chattiness: no region may keep announcing while nobody does anything
        br.navigate(page_url(base, page), settle=3)
        n = br.eval(LIVE_WATCH)
        br.pump(IDLE_SECONDS)
        live = br.eval("window.__egLive")
        chatty = [f"{w['id']} x{w['n']}" for w in live if w["n"] > MAX_IDLE_ANNOUNCEMENTS]
        check(f"{page}: {n} live regions quiet while idle (<= {MAX_IDLE_ANNOUNCEMENTS} in {IDLE_SECONDS}s)", not chatty,
              "chatty: " + ", ".join(chatty) if chatty else "")

        # ---- keyboard: every stop reachable with Tab, in DOM order, ring visible, not obscured; Shift+Tab reverses
        br.navigate(page_url(base, page), settle=2)
        probe = br.eval(KB_PROBE)
        exp = probe["expected"]
        seq, info = [], []
        for _ in range(len(exp) + 25):
            br.key("Tab", "Tab", 9)
            a = br.eval(KB_ACTIVE)
            if a is None:
                if seq:
                    break
                continue
            if seq and a["key"] == seq[0]:
                break
            if seq and a["key"] == seq[-1]:
                continue   # <input type=date> etc.: Tab walks the control's own month/day/year fields first
            seq.append(a["key"])
            info.append(a)
        mismatch = next((i for i in range(max(len(seq), len(exp))) if i >= len(seq) or i >= len(exp) or seq[i] != exp[i]), None)
        detail = f"{len(seq)} tab stops" if mismatch is None else (
            f"stop {mismatch}: got {info[mismatch]['label'] if mismatch < len(info) else 'end'}, "
            f"expected {probe['labels'][mismatch] if mismatch < len(exp) else 'end'} ({len(seq)} vs {len(exp)})")
        check(f"{page}: Tab reaches every control once, in DOM order, no positive tabindex",
              mismatch is None and probe["positive"] == 0 and len(exp) > 0, detail)
        noring = [x["label"] for x in info if not (x["fv"] and x["ring"])]
        check(f"{page}: visible :focus-visible ring on all {len(info)} stops (WCAG 2.4.7)", not noring, ", ".join(noring[:5]))
        hidden = [x["label"] for x in info if x["visiblePts"] == 0]
        check(f"{page}: focused control never hidden behind sticky content (WCAG 2.4.11)", not hidden, ", ".join(hidden[:5]))
        if len(exp) >= 4:
            br.navigate(page_url(base, page), settle=1.5)
            br.eval(KB_PROBE)
            for _ in range(4):
                br.key("Tab", "Tab", 9)
            back = []
            for _ in range(3):
                br.key("Tab", "Tab", 9, modifiers=8)   # Shift
                a = br.eval(KB_ACTIVE)
                back.append(a and a["key"])
            check(f"{page}: Shift+Tab walks the same order backwards", back == [exp[2], exp[1], exp[0]], str(back))
        skip = info[0]["label"] if info else ""
        check(f"{page}: first Tab stop is the skip link (WCAG 2.4.1)", br.eval(
            "document.querySelector('.skip-link') && window.__egKey(document.querySelector('.skip-link'))") == (seq[0] if seq else -2), skip)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--axe", required=True, help="path to axe.min.js (axe-core 4.x)")
    ap.add_argument("--base", default="file", help="'file' or the gateway URL, e.g. http://localhost:8443")
    ap.add_argument("--browser", help="path to msedge/chrome/chromium")
    ap.add_argument("--json", help="write the full report here")
    ap.add_argument("--skip-behaviour", action="store_true")
    a = ap.parse_args()

    exe = find_browser(a.browser)
    if not exe:
        print("No Chromium-based browser found (set --browser or CHROME_PATH).")
        return 2
    axe_src = pathlib.Path(a.axe).read_text(encoding="utf-8")
    report = {"base": a.base, "browser": exe, "matrix": [], "behaviour": [], "tolerated": []}
    allow_probe = a.base == "file"
    br = Browser(exe)
    failures = 0
    try:
        br.call("Page.navigate", {"url": page_url(a.base, "index.html")})
        br.pump(2)
        for theme in ("light", "dark"):
            for width in (375, 1280):
                br.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": 900, "deviceScaleFactor": 1, "mobile": width < 600})
                br.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": theme}]})
                for page in PAGES:
                    br.navigate(page_url(a.base, page), settle=0.5)
                    br.eval(f"localStorage.setItem('hg_theme', '{theme}')")
                    br.navigate(page_url(a.base, page), settle=3)
                    applied = br.eval("document.documentElement.getAttribute('data-theme')")
                    mode = br.eval("document.getElementById('mode-badge').getAttribute('data-mode')")
                    overflow = br.eval("document.documentElement.scrollWidth - window.innerWidth")
                    v = run_axe(br, axe_src)
                    bad, ok = br.problems(allow_probe)
                    report["tolerated"] += ok
                    row = {"page": page, "width": width, "theme": theme, "appliedTheme": applied, "mode": mode,
                           "axeViolations": v, "console": bad, "horizontalOverflowPx": overflow}
                    passed = not v and not bad and overflow <= 0 and applied == theme
                    row["ok"] = passed
                    failures += 0 if passed else 1
                    report["matrix"].append(row)
                    print(f"{'PASS' if passed else 'FAIL'}  {page:18s} {width:4d}px {theme:5s} mode={mode:10s} axe={len(v)} console={len(bad)} overflow={overflow}")
                    for x in v:
                        print(f"        axe {x['id']} ({x['impact']}): {x['help']} -> {x['targets']}")
                    for x in bad:
                        print("        " + x)
        if not a.skip_behaviour:
            br.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})
            br.eval("localStorage.setItem('hg_theme', 'light')")
            behaviour(br, a.base, axe_src, report)
            bad, ok = br.problems(allow_probe)
            report["tolerated"] += ok
            report["behaviourConsole"] = report.get("behaviourConsoleEarly", []) + bad
            bad = report["behaviourConsole"]
            for c in report["behaviour"]:
                print(f"{'PASS' if c['ok'] else 'FAIL'}  {c['check']}" + (f"  [{c['detail']}]" if c["detail"] else ""))
                failures += 0 if c["ok"] else 1
            for x in bad:
                print("FAIL  console during behaviour tests: " + x)
                failures += 1
    finally:
        br.close()
    for t in sorted(set(report["tolerated"])):
        print("note (expected, not a script error): " + t)
    total = len(report["matrix"]) + len(report["behaviour"])
    print(f"\n{total - failures}/{total} checks passed ({len(report['matrix'])} page/viewport/theme runs, {len(report['behaviour'])} behaviour checks)")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
