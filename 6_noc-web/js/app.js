/* =============================================================================================
   EcoGrid Sentinel v2.0 NOC - dual-mode controller (js/app.js)

   Classic script (works from file:// and under the gateway CSP "script-src 'self'").
   Data source, decided at load and re-checked in the background:
     * LIVE - the Java DMZ gateway is reachable (same origin when the gateway serves this site,
       otherwise http://localhost:8443): state arrives over Server-Sent Events from /api/stream,
       commands / chaos / reservations are POSTed to /api/command, /api/chaos, /api/reserve.
     * TWIN - no gateway: window.EcoGridDigitalTwin (js/codec-twin.js) runs the 12 RTUs, the noisy
       RF channel and the gateway pipeline in the browser and produces the same state JSON.
   Overrides: ?mode=twin forces the twin, ?gateway=http://host:port picks another gateway.
   Exposes window.EcoGridNOC for js/chaos-and-modals.js.
   ============================================================================================= */
(function (global) {
  "use strict";

  var DT = global.EcoGridDigitalTwin;
  var TOPO = global.ECOGRID_TOPOLOGY;
  var doc = global.document;

  // ------------------------------------------------------------------------------------------ helpers
  /**
   * @param {string} id
   * @returns {HTMLElement}
   */
  function byId(id) { return doc.getElementById(id); }
  /**
   * Creates an element with an optional class and text (never innerHTML, so no markup injection).
   * @template {keyof HTMLElementTagNameMap} K
   * @param {K} tag
   * @param {string|null} [className]
   * @param {*} [text]
   * @returns {HTMLElementTagNameMap[K]}
   */
  function makeEl(tag, className, text) {
    var el = doc.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = text;
    return el;
  }
  function removeAllChildren(parent) { while (parent && parent.firstChild) parent.removeChild(parent.firstChild); }
  function setText(id, text) { var el = byId(id); if (el && el.textContent !== String(text)) el.textContent = text; }
  function announce(regionId, message) {
    var region = byId(regionId);
    if (!region) return;
    region.textContent = "";
    global.setTimeout(function () { region.textContent = message; }, 60);
  }
  function fmt(v, digits) {
    if (v === null || v === undefined || isNaN(v)) return "--";
    return Number(v).toLocaleString("en-US", { minimumFractionDigits: digits || 0, maximumFractionDigits: digits || 0 });
  }
  function clock(ts) { return new Date(ts).toLocaleTimeString("en-GB"); }
  var Store = {
    read: function (key, fallback) {
      try { var v = global.localStorage.getItem(key); return v === null ? fallback : JSON.parse(v); } catch (e) { return fallback; }
    },
    write: function (key, value) { try { global.localStorage.setItem(key, JSON.stringify(value)); } catch (e) { /* storage blocked */ } },
    readSession: function (key, fallback) {
      try { var v = global.sessionStorage.getItem(key); return v === null ? fallback : JSON.parse(v); } catch (e) { return fallback; }
    },
    writeSession: function (key, value) { try { global.sessionStorage.setItem(key, JSON.stringify(value)); } catch (e) { /* storage blocked */ } }
  };
  function nodeByCode(code) { return DT.nodeByCode(code); }
  var SECTOR_LABEL = { SOLAR_BANK: "SolarBank", BATTERY_VAULT: "BatteryVault", FILTRATION_BAY: "FiltrationBay" };

  // ------------------------------------------------------------------------------------------ theme
  function initTheme() {
    var button = byId("theme-toggle");
    if (!button) return;
    var label = button.querySelector(".theme-toggle-label");
    function sync() {
      var dark = doc.documentElement.getAttribute("data-theme") === "dark";
      button.setAttribute("aria-pressed", dark ? "true" : "false");
      if (label) label.textContent = "Dark theme";
    }
    button.addEventListener("click", function () {
      var dark = doc.documentElement.getAttribute("data-theme") !== "dark";
      doc.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
      try { global.localStorage.setItem("hg_theme", dark ? "dark" : "light"); } catch (e) { /* storage blocked */ }
      sync();
    });
    global.addEventListener("storage", function (e) {
      if (e.key === "hg_theme" && (e.newValue === "dark" || e.newValue === "light")) {
        doc.documentElement.setAttribute("data-theme", e.newValue);
        sync();
      }
    });
    sync();
  }

  // =========================================================================================== data source
  var params = (function () {
    var out = {};
    try { new global.URLSearchParams(global.location.search).forEach(function (v, k) { out[k] = v; }); } catch (e) { /* old browser */ }
    return out;
  })();

  var Source = {
    mode: "connecting",       // connecting | live | twin
    base: null,
    state: null,
    twin: null,
    es: null,
    lastLiveMs: 0,
    listeners: [],
    modeListeners: [],
    twinTimer: null,
    watchTimer: null,
    probeTimer: null,

    subscribe: function (fn) { this.listeners.push(fn); if (this.state) fn(this.state); },
    onMode: function (fn) { this.modeListeners.push(fn); fn(this.mode); },
    publish: function (state) {
      this.state = state;
      for (var i = 0; i < this.listeners.length; i++) {
        try { this.listeners[i](state); } catch (e) { if (global.console) global.console.warn("EcoGridNOC listener failed", e); }
      }
    },
    setMode: function (mode) {
      if (this.mode === mode) return;
      this.mode = mode;
      for (var i = 0; i < this.modeListeners.length; i++) this.modeListeners[i](mode);
    },

    candidates: function () {
      if (params.gateway) return [params.gateway.replace(/\/+$/, "")];
      var list = [];
      var proto = global.location.protocol;
      // Static hosting (GitHub Pages) has no gateway behind it: stay in Digital Twin mode without probing.
      if (/\.github\.io$/.test(global.location.hostname)) return list;
      if (proto === "http:" || proto === "https:") list.push(global.location.origin);
      if (list.indexOf("http://localhost:8443") < 0) list.push("http://localhost:8443");
      return list;
    },

    probe: function (base) {
      var ctrl = global.AbortController ? new global.AbortController() : null;
      var timer = global.setTimeout(function () { if (ctrl) ctrl.abort(); }, 1500);
      return global.fetch(base + "/api/health", { cache: "no-store", signal: ctrl ? ctrl.signal : undefined })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) { global.clearTimeout(timer); return j && j.status === "UP" ? base : null; })
        .catch(function () { global.clearTimeout(timer); return null; });
    },

    /** Tries each gateway candidate in turn; resolves the first reachable base or null. */
    findGateway: function () {
      var self = this, list = this.candidates(), i = 0;
      function next() {
        if (i >= list.length) return Promise.resolve(null);
        return self.probe(list[i++]).then(function (b) { return b || next(); });
      }
      return next();
    },

    start: function () {
      var self = this;
      if (params.mode === "twin" || !global.fetch) { this.startTwin(); return; }
      // A probe that failed moments ago on another page is not repeated straight away.
      var recent = Store.readSession("eg_probe_failed_at", 0);
      if (!params.gateway && global.location.protocol === "file:" && Date.now() - recent < 20000) {
        this.startTwin();
        this.scheduleProbe(20000 - (Date.now() - recent));
        return;
      }
      this.setMode("connecting");
      this.findGateway().then(function (base) {
        if (base) self.startLive(base);
        else {
          Store.writeSession("eg_probe_failed_at", Date.now());
          self.startTwin();
          self.scheduleProbe(20000);
        }
      });
    },

    scheduleProbe: function (ms) {
      var self = this;
      global.clearTimeout(this.probeTimer);
      if (params.mode === "twin") return;
      this.probeTimer = global.setTimeout(function () {
        if (self.mode === "live") return;
        self.findGateway().then(function (base) {
          if (base) self.startLive(base);
          else { Store.writeSession("eg_probe_failed_at", Date.now()); self.scheduleProbe(30000); }
        });
      }, Math.max(1000, ms));
    },

    startLive: function (base) {
      var self = this;
      this.stopTwin();
      this.base = base;
      if (this.es) this.es.close();
      this.lastLiveMs = Date.now();
      var es = this.es = new global.EventSource(base + "/api/stream");
      es.addEventListener("state", function (ev) {
        var s;
        try { s = JSON.parse(ev.data); } catch (e) { return; }
        self.lastLiveMs = Date.now();
        if (self.mode !== "live") self.setMode("live");
        self.publish(s);
      });
      // EventSource reconnects by itself; the watchdog only falls back when nothing arrives for 6 s.
      global.clearInterval(this.watchTimer);
      this.watchTimer = global.setInterval(function () {
        if (Date.now() - self.lastLiveMs > 6000) {
          global.clearInterval(self.watchTimer);
          if (self.es) { self.es.close(); self.es = null; }
          self.base = null;
          self.startTwin();
          self.scheduleProbe(15000);
        }
      }, 2000);
    },

    startTwin: function () {
      var self = this;
      if (!this.twin) {
        this.twin = DT.createTwin({ seed: 62443, rateHz: 10 });
        restoreTwin(this.twin);
      }
      this.setMode("twin");
      global.clearInterval(this.twinTimer);
      var step = function () {
        self.twin.tick(Date.now());
        if (self.mode === "twin") self.publish(self.twin.state());
        persistTwin(self.twin);
      };
      step();
      this.twinTimer = global.setInterval(step, 1000);
    },
    stopTwin: function () { global.clearInterval(this.twinTimer); this.twinTimer = null; },

    post: function (path, body) {
      var headers = { "Content-Type": "application/json" };
      var token = Store.read("eg_token", null);
      if (token) headers["X-EcoGrid-Token"] = token;
      return global.fetch(this.base + path, { method: "POST", headers: headers, body: JSON.stringify(body), cache: "no-store" })
        .then(function (r) {
          return r.json().catch(function () { return {}; }).then(function (j) { j.httpStatus = r.status; return j; });
        });
    },

    /** body: {node: "F2", opcode: "SET_STATE"|"SET_TARGET_SOC"|"ALLOCATE_LOAD", state?, value?, role?} */
    command: function (body) {
      if (this.mode === "live" && this.base) return this.post("/api/command", body);
      var n = nodeByCode(body.node);
      if (!n) return Promise.resolve({ ok: false, error: "unknown node " + body.node });
      var C = DT.constants, opcode, arg;
      if (body.opcode === "SET_TARGET_SOC") { opcode = C.OP_SET_TARGET_SOC; arg = Math.round(Math.max(0, Math.min(100, body.value)) * 10); }
      else if (body.opcode === "ALLOCATE_LOAD") { opcode = C.OP_ALLOCATE_LOAD; arg = Math.round(Math.max(0, Math.min(500, body.value)) * 10); }
      else {
        opcode = C.OP_SET_STATE;
        arg = body.state !== undefined ? DT.stateNames.indexOf(String(body.state).toUpperCase()) : Math.max(0, Math.min(3, body.value | 0));
        if (arg < 0) return Promise.resolve({ ok: false, error: "state must be ACTIVE, STANDBY, MAINTENANCE or FAULT" });
      }
      var role = body.role === "ADMIN" ? C.ROLE_ADMIN : body.role === "VIEWER" ? C.ROLE_VIEWER : C.ROLE_OPERATOR;
      var r = this.twin.command(n.id, opcode, arg, role);
      persistTwin(this.twin);
      this.publish(this.twin.state());
      return Promise.resolve(r);
    },

    chaos: function (type, body) {
      body = body || {};
      body.type = type;
      if (this.mode === "live" && this.base) return this.post("/api/chaos", body);
      var r = this.twin.chaos(type, body);
      persistTwin(this.twin);
      this.publish(this.twin.state());
      return Promise.resolve(r);
    },

    /** Resolves {ok, receipt, stored} or {ok:false, code, error, stored}. */
    reserve: function (payload) {
      var self = this;
      if (this.mode === "live" && this.base) {
        return this.post("/api/reserve", payload).then(function (j) {
          j.stored = j.ok ? (self.state && self.state.resilience && /postgres/i.test(String(self.state.resilience.dbMode)) ? "PostgreSQL" : "Gateway store") : null;
          return j;
        }, function () { return self.reserveLocal(payload, "Gateway unreachable: checked in this browser"); });
      }
      return Promise.resolve(this.reserveLocal(payload, null));
    },

    reserveLocal: function (payload, note) {
      var receipts = Store.read("hg_receipts", []);
      var runtime = null;
      if (this.state) {
        for (var i = 0; i < this.state.nodes.length; i++) if (this.state.nodes[i].code === payload.node) runtime = this.state.nodes[i];
      }
      try {
        var ok = DT.checkReservation(payload, receipts.map(function (r) {
          return { node: r.node, start_date: r.start, threshold: r.threshold, status: "RESERVED" };
        }), runtime);
        var seq = Store.read("eg_local_receipt_seq", 1000) + 1;
        Store.write("eg_local_receipt_seq", seq);
        return {
          ok: true, stored: "This browser", note: note,
          receipt: { receipt_code: "LOCAL-" + payload.start_date.replace(/-/g, "").slice(2) + "-" + ok.node.code + "-" + ("0000" + seq).slice(-5),
            node_code: ok.node.code, reserved_quantity: ok.reservedQuantity }
        };
      } catch (e) {
        return { ok: false, code: e.code || "EG422", error: e.message, httpStatus: e.httpStatus || 422, stored: null, note: note };
      }
    }
  };

  // Twin persistence across page navigation (sessionStorage), so a dust storm started on the
  // overview is still blowing on the zone monitor.
  function persistTwin(t) {
    Store.writeSession("eg_twin", {
      chaos: t.chaosState, soc: t.soc, override: t.stateOverride, dl: t.downlinkSeq, commands: t.commands.slice(0, 20),
      rt: t.rt.map(function (r) { return [r.state, r.locked, r.maintenance, r.targetSoc, r.extraLoadKw]; })
    });
  }
  function restoreTwin(t) {
    var s = Store.readSession("eg_twin", null);
    if (!s) return;
    try {
      t.chaosState = s.chaos; t.soc = s.soc; t.stateOverride = s.override || {}; t.downlinkSeq = s.dl || 1;
      t.commands = s.commands || [];
      if (t.chaosState.floodUntil > Date.now()) t.fuzzNode = 2;
      s.rt.forEach(function (v, i) {
        var r = t.rt[i];
        r.state = v[0]; r.locked = v[1]; r.maintenance = v[2]; r.targetSoc = v[3]; r.extraLoadKw = v[4];
      });
    } catch (e) { /* corrupt snapshot: start fresh */ }
  }

  // ------------------------------------------------------------------------------------------ mode badge
  function initBadge() {
    var badge = byId("mode-badge");
    Source.onMode(function (mode) {
      if (!badge) return;
      badge.setAttribute("data-mode", mode === "live" ? "live" : mode === "twin" ? "twin" : "connecting");
      badge.textContent = mode === "live" ? "Live gateway" : mode === "twin" ? "Digital Twin (offline)" : "Connecting…";
    });
  }

  // ------------------------------------------------------------------------------------------ shared formatting
  function pillFor(node) {
    if (node.state === "MAINTENANCE" || node.locked) return { cls: "status-danger", text: "Maintenance · LOTO" };
    if (node.state === "FAULT") return { cls: "status-danger", text: "Fault" };
    if (!node.online) return { cls: "status-warn", text: "Offline" };
    if (node.critical) return { cls: "status-danger", text: "Critical" };
    if (node.state === "STANDBY") return { cls: "status-info", text: "Standby" };
    return { cls: "status-ok", text: "Active" };
  }
  function sourceLabel(state) { return state.mode === "live" ? "Live gateway" : "Digital Twin"; }
  function stageLabel(stage) {
    return { PRE_AUTH: "1 · pre-auth", FEC_CRYPTO: "2 · FEC + crypto", SEMANTIC: "3 · entropy", EDGE_SIS: "Edge SIS", RESILIENCE: "4 · resilience" }[stage] || stage;
  }
  function nodeCode(id) { return id === null || id === undefined || !TOPO.nodes[id] ? "—" : TOPO.nodes[id].code; }

  // =========================================================================================== overview
  function initOverview() {
    initMotion();
    var lastAnom = "", lastCmd = "";
    Source.subscribe(function (s) {
      var t = s.totals;
      setText("kpi-updated", sourceLabel(s) + " · updated " + clock(s.generatedAt));
      setText("kpi-solar", fmt(t.solarKw, 0));
      var sm = /** @type {HTMLMeterElement} */ (byId("kpi-solar-meter"));
      sm.value = Math.max(0, t.solarKw);
      sm.textContent = fmt(t.solarKw, 0) + " kW of 540 kWp";
      setText("kpi-battery", fmt(t.avgSocPct, 1));
      var bm = /** @type {HTMLMeterElement} */ (byId("kpi-battery-meter"));
      bm.value = t.avgSocPct || 0;
      bm.textContent = fmt(t.avgSocPct, 1) + " % charged";
      setText("kpi-battery-note", fmt(t.storedKwh, 0) + " kWh stored of 1,000 kWh · SIS floor 20 %");
      // filtration
      var filt = s.nodes.filter(function (n) { return n.sector === "FILTRATION_BAY"; });
      var pm = 0, tds = 0, k = 0, crit = false;
      filt.forEach(function (n) {
        if (typeof n.pm25 === "number" && n.online) { pm += n.pm25; tds += n.tds; k++; }
        if (n.critical) crit = true;
      });
      var pillHost = byId("kpi-filter-state");
      var want = crit ? "Boost · limit exceeded" : "Normal";
      if (pillHost.textContent !== want) {
        removeAllChildren(pillHost);
        pillHost.appendChild(makeEl("span", "status-pill " + (crit ? "status-warn" : "status-ok"), want));
      }
      setText("kpi-filter-note", k ? "PM2.5 " + fmt(pm / k, 0) + " µg/m³ (limit 180) · TDS " + fmt(tds / k, 0) + " ppm (limit 350)" : "Waiting for F1–F4 telemetry");
      setText("kpi-nodes", t.onlineNodes);
      var locked = s.nodes.filter(function (n) { return n.locked || n.state === "MAINTENANCE"; }).map(function (n) { return n.code; });
      setText("kpi-nodes-note", (t.criticalNodes ? t.criticalNodes + " sending CRITICAL frames · " : "") +
        (locked.length ? locked.join(", ") + " locked out (LOTO)" : "No node locked out"));
      // schematic
      setFlow("solar", t.solarKw, false);
      setFlow("load", t.campusLoadKw, false);
      setFlow("filter", t.filtrationKw, false);
      setFlow("battery", t.batteryKw, true);
      setText("scenario-label", "Scenario: " + (s.chaos.dustStorm ? "dust storm (haboob)" : "clear sky") +
        (s.chaos.flood ? " · flood attack" : "") + (s.chaos.dbBlackout ? " · database down" : ""));
      // pipeline
      var p = s.pipeline, r = s.resilience;
      setText("st-rx", fmt(p.rxPerSec, 0));
      setText("st-acc", fmt(p.acceptedPerSec, 0));
      setText("st-rl", fmt(p.rateLimitedPerSec, 0));
      setText("st-ber", fmt(p.measuredBerPercent, 2) + " %");
      setText("st-fec", fmt(p.fecFramesRepaired, 0));
      setText("st-survival", p.frameSurvivalPct === null || p.frameSurvivalPct === undefined ? "--" : fmt(p.frameSurvivalPct, 1) + " %");
      setText("st-crc", fmt(p.crcRejected, 0));
      setText("st-replay", fmt(p.replayRejected, 0));
      setText("st-gcm", fmt(p.gcmRejected, 0));
      setText("st-comp", fmt(p.compressedPct, 1) + " %");
      setText("st-payload", fmt(p.meanPayloadBytes, 2) + " B");
      setText("st-entropy", fmt(p.entropyAlerts, 0));
      var st = r.circuitBreaker;
      [["br-closed", "CLOSED"], ["br-open", "OPEN"], ["br-half", "HALF_OPEN"]].forEach(function (x) {
        byId(x[0]).setAttribute("aria-current", st === x[1] ? "true" : "false");
      });
      setText("st-ring", fmt(r.ringSize, 0) + " / 16,384");
      setText("st-wal", fmt(r.walPending, 0));
      setText("st-live", fmt(r.writtenLive, 0));
      setText("st-replayed", fmt(r.writtenReplay, 0));
      setText("st-dups", fmt(r.duplicatesAbsorbed, 0));
      setText("st-opens", fmt(r.breakerOpens, 0));
      setText("st-dbmode", "Storage: " + r.dbMode + (r.lastError ? " · last error: " + r.lastError : ""));
      // feeds (rebuilt only when they change)
      var anomKey = JSON.stringify((s.anomalies || []).slice(0, 40).map(function (a) { return [a.ts, a.count]; }));
      if (anomKey !== lastAnom) { lastAnom = anomKey; renderAnomalies(s.anomalies || []); }
      var cmdKey = JSON.stringify((s.commands || []).slice(0, 8).map(function (c) { return [c.ts, c.commandSeq]; }));
      if (cmdKey !== lastCmd) { lastCmd = cmdKey; renderCommands(s.commands || []); }
    });
  }

  function setFlow(name, kw, isBattery) {
    var path = byId("flow-" + name);
    var abs = Math.abs(kw || 0);
    var label = fmt(abs, 0) + " kW";
    if (isBattery) {
      // drawn hub -> battery; discharging reverses the arrow and the dash animation
      var discharging = kw < -0.5;
      if (discharging) { path.removeAttribute("marker-end"); path.setAttribute("marker-start", "url(#arrow-battery)"); }
      else { path.removeAttribute("marker-start"); path.setAttribute("marker-end", "url(#arrow-battery)"); }
      path.classList.toggle("is-reverse", discharging);
      setText("list-battery-label", discharging ? "Battery vault → hub (discharging)" : abs > 0.5 ? "Hub → battery vault (charging)" : "Hub ↔ battery vault (idle)");
    }
    path.classList.toggle("is-idle", abs < 0.5);
    setText("svg-flow-" + name, label);
    setText("list-flow-" + name, label);
  }

  function initMotion() {
    var button = byId("motion-toggle"), note = byId("motion-note"), fig = byId("schematic-figure");
    if (!button) return;
    var query = global.matchMedia ? global.matchMedia("(prefers-reduced-motion: reduce)") : null;
    var paused = Store.read("hg_motion", "running") === "paused";
    function apply() {
      var reduced = query && query.matches;
      fig.classList.toggle("is-animated", !paused && !reduced);
      button.setAttribute("aria-pressed", paused ? "true" : "false");
      button.textContent = paused ? "Play flow animation" : "Pause flow animation";
      note.textContent = reduced ? "Your system asks for reduced motion, so the flow stays still." : "";
    }
    button.addEventListener("click", function () { paused = !paused; Store.write("hg_motion", paused ? "paused" : "running"); apply(); });
    if (query && query.addEventListener) query.addEventListener("change", apply);
    apply();
  }

  function renderAnomalies(list) {
    var body = byId("anom-body");
    removeAllChildren(body);
    if (!list.length) {
      var tr0 = makeEl("tr"), td0 = makeEl("td", null, "No anomalies yet.");
      td0.colSpan = 7; tr0.appendChild(td0); body.appendChild(tr0);
      return;
    }
    // Newest first, but a CRITICAL alert (forged frame, entropy anomaly) is never pushed off the
    // table by a burst of rate-limit or replay rows.
    var rows = list.slice(0, 12);
    list.slice(12).filter(function (a) { return a.severity === "CRITICAL"; }).slice(0, 4).forEach(function (a) {
      for (var i = rows.length - 1; i >= 0; i--) if (rows[i].severity !== "CRITICAL") { rows.splice(i, 1); break; }
      rows.push(a);
    });
    rows.sort(function (x, y) { return y.ts - x.ts; });
    rows.forEach(function (a) {
      var tr = makeEl("tr");
      tr.appendChild(makeEl("td", null, clock(a.ts)));
      tr.appendChild(makeEl("td", null, stageLabel(a.stage)));
      tr.appendChild(makeEl("td", "mono-wrap", a.type));
      tr.appendChild(makeEl("td", "sev sev--" + a.severity, a.severity));
      tr.appendChild(makeEl("td", null, nodeCode(a.node)));
      tr.appendChild(makeEl("td", "num", fmt(a.count, 0)));
      tr.appendChild(makeEl("td", "detail", (a.detail || "") + (a.endpoint && a.node === null ? " · from " + a.endpoint : "")));
      body.appendChild(tr);
    });
  }

  function renderCommands(list) {
    var body = byId("cmd-body");
    removeAllChildren(body);
    if (!list.length) {
      var tr0 = makeEl("tr"), td0 = makeEl("td", null, "No commands yet.");
      td0.colSpan = 7; tr0.appendChild(td0); body.appendChild(tr0);
      return;
    }
    list.slice(0, 8).forEach(function (c) {
      var tr = makeEl("tr");
      tr.appendChild(makeEl("td", null, clock(c.ts)));
      tr.appendChild(makeEl("td", "mono-wrap", c.opcode + " " + c.argX10));
      tr.appendChild(makeEl("td", null, c.target));
      tr.appendChild(makeEl("td", null, c.role));
      tr.appendChild(makeEl("td", "num", fmt(c.attempts, 0)));
      tr.appendChild(makeEl("td", "sev " + (c.approved ? "" : "sev--WARNING"), c.verdict));
      tr.appendChild(makeEl("td", "num", c.latencyMs === undefined ? "--" : fmt(c.latencyMs, 1) + " ms"));
      body.appendChild(tr);
    });
  }

  // =========================================================================================== zones
  var CARD_ACTIONS = {
    common: [["state:ACTIVE", "Set state ACTIVE"], ["state:STANDBY", "Set state STANDBY"]],
    BATTERY_VAULT: [["soc:40", "Hold SoC floor at 40 %"], ["soc:20", "Release SoC floor to 20 %"]],
    FILTRATION_BAY: [["load:20", "Allocate +20 kW boost load"], ["load:0", "Release boost load"]]
  };

  function commandFromAction(code, action, role) {
    var parts = action.split(":");
    if (parts[0] === "state") return { node: code, opcode: "SET_STATE", state: parts[1], role: role || "OPERATOR" };
    if (parts[0] === "soc") return { node: code, opcode: "SET_TARGET_SOC", value: Number(parts[1]), role: role || "OPERATOR" };
    return { node: code, opcode: "ALLOCATE_LOAD", value: Number(parts[1]), role: role || "OPERATOR" };
  }

  function describeResult(r) {
    if (!r || r.ok === false && !r.verdict) return "Failed: " + ((r && r.error) || "no answer from the gateway");
    if (r.verdict === "NO_ACK") return "No signed ACK after " + (r.attempts || 4) + " tries: the RF channel is too noisy.";
    var tries = r.attempts ? " after " + r.attempts + (r.attempts === 1 ? " try" : " tries") : "";
    return (r.approved ? "Approved by the Edge SIS" : "Rejected by the Edge SIS: " + r.verdict) + tries +
      (r.latencyMs !== undefined ? " (" + fmt(r.latencyMs, 1) + " ms)" : "") + ".";
  }

  function initZones() {
    var grid = byId("node-grid");
    var cards = {};
    var filter = Store.read("eg_zone_filter", "All");
    TOPO.nodes.forEach(function (n) {
      var zone = SECTOR_LABEL[n.sector];
      var card = makeEl("article", "card node-card");
      card.setAttribute("data-zone", zone);
      card.setAttribute("aria-labelledby", "node-title-" + n.code);
      var head = makeEl("div", "node-head");
      var h = makeEl("h3");
      h.id = "node-title-" + n.code;
      h.appendChild(makeEl("span", "node-id", n.code + " · " + zone));
      h.appendChild(doc.createTextNode(n.name));
      var pill = makeEl("span", "status-pill status-ok", "Active");
      head.appendChild(h);
      head.appendChild(pill);
      card.appendChild(head);

      var dl = makeEl("dl", "node-stats");
      var fields = {};
      function stat(key, label) {
        dl.appendChild(makeEl("dt", null, label));
        fields[key] = makeEl("dd", null, "--");
        dl.appendChild(fields[key]);
      }
      stat("power", "Power");
      stat("volt", "Voltage / current");
      stat("temp", "Temperature (max " + n.maxTempC + " °C)");
      if (n.sector === "SOLAR_BANK") stat("aux", "Irradiance");
      if (n.sector === "BATTERY_VAULT") stat("aux", "State of charge");
      if (n.sector === "FILTRATION_BAY") { stat("aux", "PM2.5 (max " + n.maxPm25 + ")"); stat("tds", "TDS (max " + n.maxTdsPpm + " ppm)"); }
      stat("entropy", "Entropy H_MM");
      stat("frames", "Frames / FEC fixes");
      card.appendChild(dl);

      var meter = null;
      if (n.sector === "BATTERY_VAULT") {
        meter = makeEl("meter", "kpi-meter node-meter");
        meter.min = 0; meter.max = 100; meter.low = 25; meter.high = 80; meter.optimum = 85; meter.value = 0;
        meter.setAttribute("aria-label", n.code + " state of charge");
        meter.textContent = "0 %";
        card.appendChild(meter);
      }

      var actions = makeEl("div", "node-actions");
      var field = makeEl("div", "field");
      var label = makeEl("label", null, "Command");
      label.htmlFor = "cmd-" + n.code;
      var select = makeEl("select", "select-inline");
      select.id = "cmd-" + n.code;
      CARD_ACTIONS.common.concat(CARD_ACTIONS[n.sector] || []).forEach(function (o) {
        var opt = makeEl("option", null, o[1]);
        opt.value = o[0];
        select.appendChild(opt);
      });
      field.appendChild(label);
      field.appendChild(select);
      var btn = makeEl("button", "btn", "Send to " + n.code);
      btn.type = "button";
      var result = makeEl("p", "node-result");
      result.id = "result-" + n.code;
      btn.setAttribute("aria-describedby", result.id);
      btn.addEventListener("click", function () {
        btn.disabled = true;
        result.textContent = "Sending signed command…";
        Source.command(commandFromAction(n.code, select.value)).then(function (r) {
          var text = describeResult(r);
          result.textContent = text;
          announce("zone-status", n.code + ": " + text);
          card.classList.remove("is-flash");
          void card.offsetWidth;
          card.classList.add("is-flash");
        }, function (e) {
          result.textContent = "Failed: " + e.message;
        }).then(function () { btn.disabled = false; });
      });
      actions.appendChild(field);
      actions.appendChild(btn);
      card.appendChild(actions);
      card.appendChild(result);
      grid.appendChild(card);
      cards[n.code] = { card: card, pill: pill, fields: fields, meter: meter, node: n };
    });

    initTabs(filter, function (zone) {
      var shown = 0;
      Object.keys(cards).forEach(function (code) {
        var c = cards[code], visible = zone === "All" || c.card.getAttribute("data-zone") === zone;
        c.card.hidden = !visible;
        if (visible) shown++;
      });
      setText("node-summary", zone === "All" ? "Showing all 12 nodes." : "Showing " + shown + " " + zone + " nodes.");
      Store.write("eg_zone_filter", zone);
    });

    Source.subscribe(function (s) {
      setText("nodes-updated", sourceLabel(s) + " · updated " + clock(s.generatedAt));
      var receipts = Store.read("hg_receipts", []);
      var today = new Date().toISOString().slice(0, 10);
      s.nodes.forEach(function (n) {
        var c = cards[n.code];
        if (!c) return;
        var p = pillFor(n);
        var reserved = receipts.some(function (r) { return r.node === n.code && r.start === today; });
        var text = p.text + (reserved ? " · reserved today" : "");
        if (c.pill.textContent !== text) { c.pill.textContent = text; c.pill.className = "status-pill " + p.cls; }
        c.card.classList.toggle("is-critical", !!n.critical);
        c.card.classList.toggle("is-offline", !n.online);
        c.fields.power.textContent = fmt(n.powerKw, 1) + " kW";
        c.fields.volt.textContent = fmt(n.voltageV, 1) + " V · " + fmt(n.currentA, 1) + " A";
        c.fields.temp.textContent = fmt(n.tempC, 1) + " °C";
        if (n.sector === "SOLAR_BANK") c.fields.aux.textContent = fmt(n.irradiance, 0) + " W/m²";
        if (n.sector === "BATTERY_VAULT") {
          c.fields.aux.textContent = fmt(n.socPct, 1) + " %";
          if (c.meter && typeof n.socPct === "number") { c.meter.value = n.socPct; c.meter.textContent = fmt(n.socPct, 1) + " %"; }
        }
        if (n.sector === "FILTRATION_BAY") {
          c.fields.aux.textContent = fmt(n.pm25, 1) + " µg/m³";
          c.fields.tds.textContent = fmt(n.tds, 0) + " ppm";
        }
        var e = n.entropy || {};
        c.fields.entropy.textContent = e.class === "WARMUP" || e.class === undefined ? "warming up (" + (e.samples || 0) + "/64)" : fmt(e.hmm, 2) + " bits · " + e.class;
        c.fields.frames.textContent = fmt(n.frames, 0) + " / " + fmt(n.fecRepairs, 0);
      });
    });

    // Edge SIS interlock test
    var TESTS = {
      loto: { cmd: { node: "F2", opcode: "SET_STATE", state: "ACTIVE", role: "OPERATOR" }, expect: "REJECT_MAINTENANCE_LOTO", what: "Start F2" },
      dod: { cmd: { node: "B1", opcode: "SET_TARGET_SOC", value: 15, role: "OPERATOR" }, expect: "REJECT_BATTERY_DOD_LIMIT", what: "B1 SoC floor 15 %" },
      role: { cmd: { node: "S1", opcode: "SET_STATE", state: "STANDBY", role: "VIEWER" }, expect: "REJECT_UNAUTHORIZED_ROLE", what: "Stop S1 as VIEWER" },
      ok: { cmd: { node: "B2", opcode: "SET_TARGET_SOC", value: 40, role: "OPERATOR" }, expect: "APPROVED", what: "B2 SoC floor 40 %" }
    };
    var out = byId("sis-result");
    Array.prototype.forEach.call(doc.querySelectorAll("[data-sis-test]"), function (b) {
      b.addEventListener("click", function () {
        var t = TESTS[b.getAttribute("data-sis-test")];
        b.disabled = true;
        out.removeAttribute("data-verdict");
        out.textContent = t.what + ": sending signed command…";
        Source.command(t.cmd).then(function (r) {
          var verdict = r && r.verdict ? r.verdict : "ERROR";
          var pass = verdict === t.expect;
          out.setAttribute("data-verdict", verdict === "APPROVED" ? "approved" : "rejected");
          out.textContent = t.what + ": " + describeResult(r) + " Expected " + t.expect + (pass ? ": test passed." : ": test did not match" +
            (verdict === "NO_ACK" ? " because the ACK was lost; try again or lower the BER." : "."));
        }).then(function () { b.disabled = false; });
      });
    });
  }

  function initTabs(initial, onSelect) {
    var tabs = Array.prototype.slice.call(doc.querySelectorAll('[role="tab"]'));
    var panel = byId("node-panel");
    function select(tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.tabIndex = on ? 0 : -1;
      });
      panel.setAttribute("aria-labelledby", tab.id);
      if (focus) tab.focus();
      onSelect(tab.getAttribute("data-zone"));
    }
    tabs.forEach(function (tab, i) {
      tab.addEventListener("click", function () { select(tab, false); });
      tab.addEventListener("keydown", function (e) {
        var j = null;
        if (e.key === "ArrowRight") j = (i + 1) % tabs.length;
        else if (e.key === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
        else if (e.key === "Home") j = 0;
        else if (e.key === "End") j = tabs.length - 1;
        if (j !== null) { e.preventDefault(); select(tabs[j], true); }
      });
    });
    var start = tabs.filter(function (t) { return t.getAttribute("data-zone") === initial; })[0] || tabs[0];
    select(start, false);
  }

  // =========================================================================================== reserve
  function initReserve() {
    var form = /** @type {HTMLFormElement} */ (byId("reserve-form"));
    /**
     * @type {{id: HTMLInputElement, email: HTMLInputElement, zone: HTMLSelectElement, node: HTMLSelectElement,
     *         date: HTMLInputElement, duration: HTMLInputElement, threshold: HTMLInputElement,
     *         out: HTMLOutputElement, notes: HTMLTextAreaElement}}
     */
    var f = /** @type {any} */ ({
      id: byId("requester-id"), email: byId("email"), zone: byId("zone"), node: byId("node"), date: byId("start-date"),
      duration: byId("duration"), threshold: byId("threshold"), out: byId("threshold-out"), notes: byId("notes")
    });
    var today = new Date(), max = new Date(Date.now() + 14 * 86400000);
    function iso(d) { return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10); }
    f.date.min = iso(today);
    f.date.max = iso(max);
    if (!f.date.value) f.date.value = iso(today);

    Source.onMode(function (mode) {
      setText("submit-target", mode === "live" ? "Sent to the live gateway: PostgreSQL reserve_resource() decides." :
        mode === "twin" ? "Gateway offline: the same rules run in this browser and the receipt is saved here." : "Checking where to send the request…");
    });

    function ceilingFor(code) { var n = nodeByCode(code); return n ? DT.ceilingFor(n) : 95; }
    function lockedNow(code) {
      var s = Source.state;
      if (s) for (var i = 0; i < s.nodes.length; i++) if (s.nodes[i].code === code) return s.nodes[i].locked || s.nodes[i].state === "MAINTENANCE" || s.nodes[i].state === "FAULT";
      var n = nodeByCode(code);
      return n ? n.locked || n.state === "MAINTENANCE" : false;
    }

    function fillNodes() {
      var zone = f.zone.value;
      removeAllChildren(f.node);
      if (!zone) {
        var o0 = makeEl("option", null, "Choose a zone first"); o0.value = ""; f.node.appendChild(o0);
        f.node.disabled = true;
        return;
      }
      var o = makeEl("option", null, "Choose a node"); o.value = ""; f.node.appendChild(o);
      TOPO.nodes.filter(function (n) { return n.sector === zone; }).forEach(function (n) {
        var locked = lockedNow(n.code);
        var opt = makeEl("option", null, n.code + " · " + n.name + " (" + n.capacity + " " + n.unit.replace("_load", "") + ")" + (locked ? " · under maintenance" : ""));
        opt.value = n.code;
        opt.disabled = locked;
        f.node.appendChild(opt);
      });
      f.node.disabled = false;
    }
    f.zone.addEventListener("change", function () { fillNodes(); validate("zone"); syncThreshold(); });
    f.node.addEventListener("change", function () { validate("node"); syncThreshold(); });

    function syncThreshold() {
      var v = Number(f.threshold.value);
      f.out.textContent = v + " %";
      f.threshold.setAttribute("aria-valuetext", v + " %");
      setText("threshold-hint", f.node.value ? "Most you can book on " + f.node.value + ": " + ceilingFor(f.node.value) +
        " % of rated capacity" + (f.zone.value === "BATTERY_VAULT" ? " (depth of discharge, so the 20 % SoC floor holds)." : ".") :
        "For a battery this is the depth of discharge you reserve. Alerts fire when the node passes this share.");
      if (f.threshold.getAttribute("aria-invalid") === "true") validate("threshold");
    }
    f.threshold.addEventListener("input", syncThreshold);
    f.notes.addEventListener("input", function () { setText("notes-count", f.notes.value.length + " / 200 characters"); });

    function radios() { return Array.prototype.slice.call(form.querySelectorAll('input[name="priority"]')); }
    function checks() { return Array.prototype.slice.call(form.querySelectorAll('input[name="channels"]')); }
    function priority() { var r = radios().filter(function (x) { return x.checked; })[0]; return r ? r.value : ""; }
    function channels() { return checks().filter(function (x) { return x.checked; }).map(function (x) { return x.value; }); }

    var RULES = {
      id: function () {
        var v = f.id.value.trim().toUpperCase();
        if (!v) return "Enter your student or lab ID.";
        return /^(UOB-[0-9]{4}-[0-9]{5}|LAB-[A-Z]{2,4}-[0-9]{2})$/.test(v) ? "" : "Use the format UOB-2024-12345 or LAB-IT-07.";
      },
      email: function () {
        var v = f.email.value.trim();
        if (!v) return "Enter your campus email.";
        return /^[A-Za-z0-9._%+-]+@uobabylon\.edu\.iq$/.test(v) ? "" : "Use your @uobabylon.edu.iq address.";
      },
      zone: function () { return f.zone.value ? "" : "Choose a zone."; },
      node: function () {
        if (!f.node.value) return "Choose a node.";
        return lockedNow(f.node.value) ? f.node.value + " is under maintenance (lockout-tagout) and cannot be booked." : "";
      },
      date: function () {
        var v = f.date.value;
        if (!v) return "Choose a start date.";
        return v < f.date.min || v > f.date.max ? "Pick a date from today to 14 days ahead." : "";
      },
      duration: function () {
        var v = Number(f.duration.value);
        return Number.isInteger(v) && v >= 1 && v <= 4 ? "" : "Enter whole hours from 1 to 4.";
      },
      threshold: function () {
        if (!f.node.value) return "";
        var c = ceilingFor(f.node.value), v = Number(f.threshold.value);
        return v <= c ? "" : f.node.value + " allows at most " + c + " %" + (f.zone.value === "BATTERY_VAULT" ? " depth of discharge (20 % SoC floor)." : ".");
      },
      priority: function () { return priority() ? "" : "Choose an alert priority."; },
      channel: function () {
        var ch = channels();
        if (!ch.length) return "Choose at least one alert channel.";
        return priority() === "critical" && ch.indexOf("sms") < 0 ? "Critical alerts must include SMS." : "";
      }
    };
    var TARGET = { id: f.id, email: f.email, zone: f.zone, node: f.node, date: f.date, duration: f.duration, threshold: f.threshold,
      priority: byId("priority-low"), channel: byId("channel-dashboard") };
    var ERROR_ID = { id: "requester-id-error", email: "email-error", zone: "zone-error", node: "node-error", date: "start-date-error",
      duration: "duration-error", threshold: "threshold-error", priority: "priority-error", channel: "channel-error" };

    function validate(key) {
      var msg = RULES[key]();
      setText(ERROR_ID[key], msg);
      if (key === "priority" || key === "channel") {
        byId(key === "priority" ? "priority-group" : "channel-group").classList.toggle("has-error", !!msg);
      } else {
        TARGET[key].setAttribute("aria-invalid", msg ? "true" : "false");
        TARGET[key].classList.toggle("is-valid", !msg);
      }
      return msg;
    }
    /** @type {Array<[string, HTMLInputElement]>} */ ([["id", f.id], ["email", f.email], ["date", f.date], ["duration", f.duration]]).forEach(function (x) {
      x[1].addEventListener("blur", function () { if (x[1].value) validate(x[0]); });
      x[1].addEventListener("input", function () { if (x[1].getAttribute("aria-invalid") === "true") validate(x[0]); });
    });
    radios().forEach(function (r) { r.addEventListener("change", function () { validate("priority"); if (byId("channel-error").textContent) validate("channel"); }); });
    checks().forEach(function (c) { c.addEventListener("change", function () { validate("channel"); }); });

    var summary = byId("error-summary");
    function showSummary(problems) {
      var list = byId("error-list");
      removeAllChildren(list);
      problems.forEach(function (p) {
        var li = makeEl("li");
        if (p.target) {
          var a = makeEl("a", null, p.msg);
          a.href = "#" + p.target.id;
          a.addEventListener("click", function (e) { e.preventDefault(); p.target.focus(); });
          li.appendChild(a);
        } else {
          li.textContent = p.msg;
        }
        list.appendChild(li);
      });
      setText("error-count", problems.length);
      summary.hidden = false;
      summary.focus();
    }

    form.addEventListener("submit", function (e) {
      e.preventDefault();
      byId("success-box").hidden = true;
      var problems = [];
      Object.keys(RULES).forEach(function (k) { var m = validate(k); if (m) problems.push({ msg: m, target: TARGET[k] }); });
      if (problems.length) { showSummary(problems); announce("form-status", problems.length + " problem(s) in the form."); return; }
      summary.hidden = true;
      var payload = {
        node: f.node.value, requester_id: f.id.value.trim().toUpperCase(), email: f.email.value.trim(), start_date: f.date.value,
        duration: Number(f.duration.value), threshold: Number(f.threshold.value), priority: priority(), channels: channels(),
        notes: f.notes.value.trim() || null, csrf_token: /** @type {HTMLInputElement} */ (byId("csrf-token")).value
      };
      var submit = /** @type {HTMLButtonElement} */ (form.querySelector('button[type="submit"]'));
      submit.disabled = true;
      Source.reserve(payload).then(function (r) {
        if (!r.ok) {
          showSummary([{ msg: (r.code ? r.code + ": " : "") + r.error, target: r.code === "EG004" ? TARGET.channel : r.code === "EG001" ? f.node : f.threshold }]);
          announce("form-status", "The reservation was refused: " + r.error);
          return;
        }
        var rec = {
          receipt: r.receipt.receipt_code, requester: payload.requester_id, node: payload.node, start: payload.start_date,
          hours: payload.duration, threshold: payload.threshold, priority: payload.priority, channels: payload.channels,
          stored: r.stored + (r.note ? " (" + r.note + ")" : ""), quantity: r.receipt.reserved_quantity
        };
        var receipts = Store.read("hg_receipts", []);
        receipts.unshift(rec);
        Store.write("hg_receipts", receipts.slice(0, 50));
        renderReceipts();
        var n = nodeByCode(payload.node);
        setText("success-text", "Receipt " + rec.receipt + ": " + payload.threshold + " % of " + payload.node + " (" + fmt(rec.quantity, 1) + " " +
          n.unit.replace("_load", "") + ") on " + payload.start_date + " for " + payload.duration + " h. Stored in: " + rec.stored + ".");
        byId("success-box").hidden = false;
        byId("success-box").focus();
        announce("form-status", "Reservation confirmed, receipt " + rec.receipt + ".");
        // WCAG 3.3.7: requester ID and email stay filled in for the next booking.
        f.zone.value = ""; fillNodes(); f.duration.value = "1"; f.threshold.value = "70"; f.notes.value = "";
        radios().forEach(function (x) { x.checked = false; });
        checks().forEach(function (x) { x.checked = false; });
        ["zone", "node", "duration", "threshold"].forEach(function (k) { TARGET[k].removeAttribute("aria-invalid"); TARGET[k].classList.remove("is-valid"); });
        setText("notes-count", "0 / 200 characters");
        syncThreshold();
      }).then(function () { submit.disabled = false; });
    });

    function renderReceipts() {
      var body = byId("receipts-body");
      var receipts = Store.read("hg_receipts", []);
      removeAllChildren(body);
      if (!receipts.length) {
        var tr0 = makeEl("tr"), td0 = makeEl("td", null, "No reservations yet.");
        td0.colSpan = 10; tr0.appendChild(td0); body.appendChild(tr0);
        return;
      }
      receipts.forEach(function (r, i) {
        var tr = makeEl("tr");
        var th = makeEl("th", null, r.receipt); th.scope = "row"; tr.appendChild(th);
        tr.appendChild(makeEl("td", null, r.requester));
        tr.appendChild(makeEl("td", null, r.node));
        tr.appendChild(makeEl("td", null, r.start));
        tr.appendChild(makeEl("td", "num", r.hours));
        tr.appendChild(makeEl("td", "num", r.threshold + " %"));
        tr.appendChild(makeEl("td", null, r.priority));
        tr.appendChild(makeEl("td", null, (r.channels || []).join(", ")));
        tr.appendChild(makeEl("td", null, r.stored));
        var td = makeEl("td");
        var b = makeEl("button", "btn btn--danger", "Remove");
        b.type = "button";
        b.setAttribute("aria-label", "Remove receipt " + r.receipt + " from this browser");
        b.addEventListener("click", function () {
          var list = Store.read("hg_receipts", []);
          list.splice(i, 1);
          Store.write("hg_receipts", list);
          renderReceipts();
          announce("form-status", "Receipt " + r.receipt + " removed from this browser.");
          byId("receipts-title").focus();
        });
        td.appendChild(b);
        tr.appendChild(td);
        body.appendChild(tr);
      });
    }
    byId("clear-receipts").addEventListener("click", function () {
      Store.write("hg_receipts", []);
      renderReceipts();
      announce("form-status", "All receipts cleared from this browser.");
    });
    global.addEventListener("storage", function (e) { if (e.key === "hg_receipts") renderReceipts(); });
    renderReceipts();
    syncThreshold();
  }

  // =========================================================================================== architecture
  function initArchitecture() {
    var acc = byId("wcag-accordion");
    if (acc) {
      var items = Array.prototype.slice.call(acc.querySelectorAll("details"));
      var status = function () {
        var open = items.filter(function (d) { return d.open; }).length;
        setText("accordion-status", open + " of " + items.length + " sections open.");
      };
      items.forEach(function (d) { d.addEventListener("toggle", status); });
      byId("expand-all").addEventListener("click", function () { items.forEach(function (d) { d.open = true; }); status(); });
      byId("collapse-all").addEventListener("click", function () { items.forEach(function (d) { d.open = false; }); status(); });
      status();
    }
    var run = byId("run-selftest");
    if (!run) return;
    run.addEventListener("click", function () {
      var res = DT.runGoldenVectors();
      var body = byId("selftest-body");
      removeAllChildren(body);
      res.frames.forEach(function (fr) {
        var tr = makeEl("tr");
        var th = makeEl("th", null, fr.id); th.scope = "row"; tr.appendChild(th);
        tr.appendChild(makeEl("td", null, fr.name));
        tr.appendChild(makeEl("td", "mono-wrap", fr.status + (fr.sis ? " · SIS " + fr.sis : "")));
        tr.appendChild(makeEl("td", "num", fr.corrected));
        tr.appendChild(makeEl("td", "sev " + (fr.ok ? "" : "sev--CRITICAL"), fr.ok ? "Pass" : "FAIL"));
        body.appendChild(tr);
      });
      res.entropy.forEach(function (en, i) {
        var tr = makeEl("tr");
        var th = makeEl("th", null, "E" + (i + 1)); th.scope = "row"; tr.appendChild(th);
        tr.appendChild(makeEl("td", null, en.name));
        tr.appendChild(makeEl("td", "mono-wrap", en.classification + " · H_MM " + fmt(en.hMm, 3)));
        tr.appendChild(makeEl("td", "num", "—"));
        tr.appendChild(makeEl("td", "sev " + (en.ok ? "" : "sev--CRITICAL"), en.ok ? "Pass" : "FAIL"));
        body.appendChild(tr);
      });
      var text = res.framePass + "/" + res.frameTotal + " frame vectors, " + res.entropy.filter(function (e) { return e.ok; }).length + "/" +
        res.entropy.length + " entropy vectors, " + res.passed + "/" + (res.passed + res.failed) + " checks passed (NIST AES-256, GCM TC16, CRC-32 included).";
      setText("selftest-summary", text);
      DT.crossCheckWebCrypto().then(function (x) {
        if (x) setText("selftest-summary", text + (x.equal ? " WebCrypto AES-GCM gives the same bytes." : " WebCrypto MISMATCH."));
        else setText("selftest-summary", text + " WebCrypto is not available on file:// in this browser, so that cross-check was skipped.");
        global.__egSelfTest = { result: res, webcrypto: x };
      });
    });
  }

  // =========================================================================================== boot
  global.EcoGridNOC = { source: Source, store: Store, describeResult: describeResult, announce: announce, fmt: fmt, byId: byId, makeEl: makeEl };

  function boot() {
    if (!DT || !TOPO) {
      if (global.console) global.console.error("EcoGrid NOC: js/topology.generated.js or js/codec-twin.js did not load");
      return;
    }
    initTheme();
    initBadge();
    var page = doc.body.getAttribute("data-page");
    if (page === "overview") initOverview();
    else if (page === "zones") initZones();
    else if (page === "reserve") initReserve();
    else if (page === "architecture") initArchitecture();
    Source.start();
  }
  if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", boot);
  else boot();
})(window);
