#!/usr/bin/env python3
"""
EcoGrid Sentinel v2.1 - cross-platform build + regression runner (roadmap #16).

One command on Windows, Linux, macOS or WSL runs every suite the repository has and prints one table:

  ssot      sync_topology --check (XSD 1.0 + 1.1), XPath audit, XSD 1.1 mutations, info-theory lab selftest
  network   Cisco ACL conduit matrix (model); live nftables packet probes when run as root on Linux
  cpp       CMake build, 15 golden vectors, RTU daemon self-test (Modbus/GPIO plant bus included)
  java      javac --release 17 + gateway self-test (codec, guards, entropy, breaker, WAL group commit)
  sql       PostgreSQL 01-04 into a scratch database (20 ACID / partitioning / least-privilege tests)
  web       tsc --checkJs type gate; headless WCAG / keyboard / live-region checks of the 4 NOC pages
  live      RTU daemon -> UDP 5001 (1.5 % BER) -> gateway -> PostgreSQL: 12 RTUs online, Edge SIS rejects,
            ACID reservations, Chaos #4 blackout (breaker OPEN -> WAL -> CLOSED), exactly-once rows,
            then the browser checks against the live gateway

Tools come from PATH or from a portable toolchain folder (--toolchain, default ../_toolchain) laid out as
jdk/, cmake/, w64devkit/ (Windows), python/, pgsql/ (+ pgdata/), m2/ (PostgreSQL JDBC jar), dl/axe.min.js.
A suite whose tools are missing is reported SKIP, never silently PASS. Exit code 0 = no FAIL.

  python tools/run_all_tests.py                 # everything available
  python tools/run_all_tests.py --quick         # no live chain, no browser (about a minute)
  python tools/run_all_tests.py --only cpp,java --json var/report.json
"""
import argparse
import glob
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
IS_WIN = os.name == "nt"
EXE = ".exe" if IS_WIN else ""
SEP = ";" if IS_WIN else ":"
SUITES = ["ssot", "network", "cpp", "java", "sql", "web", "live"]


class Runner:
    def __init__(self, a):
        self.a = a
        self.results = []
        self.tc = pathlib.Path(a.toolchain) if a.toolchain else ROOT.parent / "_toolchain"
        self.run_dir = pathlib.Path(tempfile.mkdtemp(prefix="ecogrid-tests-"))
        self.started = []          # processes this runner started (only these are ever stopped)
        self.pg_started_here = False
        self.db_name = None
        self.env = dict(os.environ, PYTHONIOENCODING="utf-8")
        if IS_WIN and (self.tc / "w64devkit" / "bin").is_dir():
            self.env["PATH"] = str(self.tc / "w64devkit" / "bin") + os.pathsep + self.env.get("PATH", "")

    # ------------------------------------------------------------------------------------------ plumbing
    def add(self, suite, step, status, detail=""):
        self.results.append({"suite": suite, "step": step, "status": status, "detail": detail})
        mark = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "skip"}[status]
        print(f"  [{mark}] {step}" + (f"  - {detail}" if detail else ""), flush=True)

    def tool(self, name, *extra):
        for c in extra:
            if c and pathlib.Path(c).is_file():
                return str(c)
        return shutil.which(name, path=self.env.get("PATH"))

    def run(self, argv, cwd=ROOT, timeout=900, capture=True):
        try:
            # capture=False sends output to DEVNULL: a daemon that pg_ctl spawns inherits our pipe otherwise and the
            # read never sees EOF (on Windows not even after the timeout kills pg_ctl).
            p = subprocess.run([str(x) for x in argv], cwd=str(cwd), env=self.env, timeout=timeout, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                               stderr=subprocess.STDOUT if capture else subprocess.DEVNULL,
                               text=True, encoding="utf-8", errors="replace")
            return p.returncode, (p.stdout or "")
        except subprocess.TimeoutExpired:
            return 124, f"timeout after {timeout}s"
        except OSError as e:
            return 127, str(e)

    @staticmethod
    def last(text, needle=""):
        all_lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        lines = [ln for ln in all_lines if needle.lower() in ln.lower()] or all_lines
        return lines[-1][:160] if lines else ""

    def py_step(self, suite, step, script, args=(), skip_codes=(2,), needle=""):
        code, out = self.run([sys.executable, script, *args])
        if code == 0:
            self.add(suite, step, "PASS", self.last(out, needle))
        elif code in skip_codes:
            self.add(suite, step, "SKIP", self.last(out) or f"exit {code}")
        else:
            print(out[-3000:])
            self.add(suite, step, "FAIL", f"exit {code}: {self.last(out)}")

    # ------------------------------------------------------------------------------------------ suites
    def ssot(self):
        self.py_step("ssot", "SSOT sync --check (XSD 1.0 + 1.1)", "tools/sync_topology.py", ["--check"], needle="xsd")
        self.py_step("ssot", "XPath audit queries", "tools/verify_xpath.py", needle="pass")
        self.py_step("ssot", "XSD 1.1 assertion mutations", "tools/verify_xsd11.py", needle="pass")
        self.py_step("ssot", "Info-theory lab selftest", "2_coding-infotheory/entropy_and_fec_lab.py", ["selftest"], needle="pass")

    def network(self):
        self.py_step("network", "Cisco ACL conduit matrix (model)", "tools/verify_acl_matrix.py", needle="flows")
        self.py_step("network", "nftables packet probes (Linux root)", "tools/acl_netns_probe.py", needle="flows")

    def cpp(self):
        cmake = self.tool("cmake", self.tc / "cmake" / "bin" / f"cmake{EXE}")
        build = ROOT / "1_edge-cpp" / "build"
        if not self.a.skip_build:
            if not cmake:
                self.add("cpp", "C++ build", "SKIP", "cmake not found")
            else:
                gen = []
                if IS_WIN and shutil.which("mingw32-make", path=self.env["PATH"]) and not (build / "CMakeCache.txt").exists():
                    gen = ["-G", "MinGW Makefiles"]
                code, out = self.run([cmake, "-S", "1_edge-cpp", "-B", build, "-DCMAKE_BUILD_TYPE=Release", *gen])
                if code == 0:
                    code, out = self.run([cmake, "--build", build, "-j", "4"])
                self.add("cpp", "C++ build", "PASS" if code == 0 else "FAIL",
                         "sector_sim + test_vectors_cpp" if code == 0 else self.last(out, "error") or f"exit {code}")
        tv, sim = build / f"test_vectors_cpp{EXE}", build / f"sector_sim{EXE}"
        if not tv.exists() or not sim.exists():
            self.add("cpp", "C++ golden vectors + RTU self-test", "SKIP" if not cmake else "FAIL", "binaries missing")
            return
        code, out = self.run([tv, "shared/test_vectors.json"])
        self.add("cpp", "C++ golden vectors", "PASS" if code == 0 else "FAIL", self.last(out, "pass") or f"exit {code}")
        code, out = self.run([sim, "--self-test"])
        self.add("cpp", "RTU daemon self-test", "PASS" if code == 0 else "FAIL", self.last(out) or f"exit {code}")

    def java_home(self):
        jh = os.environ.get("JAVA_HOME")
        for cand in ([jh] if jh else []) + [str(self.tc / "jdk")]:
            if cand and (pathlib.Path(cand) / "bin" / f"javac{EXE}").is_file():
                return pathlib.Path(cand) / "bin"
        j = shutil.which("javac")
        return pathlib.Path(j).parent if j else None

    def pg_jar(self):
        pats = [str(self.tc / "m2" / "org" / "postgresql" / "postgresql" / "*" / "postgresql-*.jar"),
                str(pathlib.Path.home() / ".m2" / "repository" / "org" / "postgresql" / "postgresql" / "*" / "postgresql-*.jar")]
        for p in pats:
            hits = sorted(h for h in glob.glob(p) if not h.endswith(("-sources.jar", "-javadoc.jar")))
            if hits:
                return hits[-1]
        return None

    def classpath(self):
        cp = [str(ROOT / "4_middleware-java" / "build" / "classes")]
        jar = self.pg_jar()
        return SEP.join(cp + ([jar] if jar else []))

    def java(self):
        jb = self.java_home()
        if not jb:
            self.add("java", "Java build + self-test", "SKIP", "no JDK 17+ found (JAVA_HOME / PATH / toolchain/jdk)")
            return
        out_dir = ROOT / "4_middleware-java" / "build" / "classes"
        if not self.a.skip_build:
            srcs = sorted(str(p) for p in (ROOT / "4_middleware-java" / "src" / "main" / "java").rglob("*.java"))
            lst = self.run_dir / "java-sources.txt"
            lst.write_text("\n".join('"' + s.replace("\\", "/") + '"' for s in srcs), encoding="utf-8")
            code, out = self.run([jb / f"javac{EXE}", "--release", "17", "-Xlint:all", "-Xlint:-serial", "-Xlint:-options",
                                  "-d", out_dir, f"@{lst}"])
            warn = out.count("warning:")
            self.add("java", "javac --release 17 -Xlint:all", "PASS" if code == 0 and warn == 0 else "FAIL",
                     f"{len(srcs)} sources, 0 warnings" if code == 0 and warn == 0 else self.last(out, "error") or f"{warn} warnings")
        code, out = self.run([jb / f"java{EXE}", "-cp", self.classpath(), "com.ecogrid.GatewayMain", "--self-test"], timeout=600)
        self.add("java", "Gateway self-test", "PASS" if code == 0 else "FAIL", self.last(out, "SELF-TEST") or f"exit {code}")

    # ---- PostgreSQL
    def pg_bin(self):
        local = self.tc / "pgsql" / "bin" / f"psql{EXE}"
        if local.is_file():
            return local.parent
        p = shutil.which("psql")
        return pathlib.Path(p).parent if p else None

    def psql(self, *args, db="postgres"):
        return self.run([self.pg_bin() / f"psql{EXE}", "-h", self.a.pg_host, "-p", str(self.pg_port), "-U", self.a.pg_user,
                         "-d", db, "-v", "ON_ERROR_STOP=1", *args], timeout=600)

    def pg_ready(self):
        code, _ = self.psql("-tAc", "select 1")
        return code == 0

    def sql(self):
        if self.a.skip_db or not self.pg_bin():
            self.add("sql", "PostgreSQL suite", "SKIP", "--skip-db" if self.a.skip_db else "psql not found")
            return
        pgdata = self.tc / "pgdata"
        self.pg_port = self.a.pg_port or int(os.environ.get("PGPORT") or (55432 if pgdata.is_dir() else 5432))
        if not self.pg_ready() and pgdata.is_dir() and (self.pg_bin() / f"pg_ctl{EXE}").is_file():
            code, out = self.run([self.pg_bin() / f"pg_ctl{EXE}", "-D", pgdata, "-o", f"-p {self.pg_port}",
                                  "-l", self.run_dir / "postgres.log", "-w", "start"], timeout=120, capture=False)
            self.pg_started_here = code == 0
        if not self.pg_ready():
            self.add("sql", "PostgreSQL suite", "SKIP", f"no server on {self.a.pg_host}:{self.pg_port}")
            return
        self.db_name = f"ecogrid_test_{os.getpid()}"
        self.psql("-qc", f"DROP DATABASE IF EXISTS {self.db_name}")
        code, out = self.psql("-qc", f"CREATE DATABASE {self.db_name}")
        if code != 0:
            self.add("sql", "PostgreSQL suite", "FAIL", self.last(out))
            self.db_name = None
            return
        ok = True
        for f in ("01_schema_3nf.sql", "02_procs_triggers.sql", "03_seed_topology.sql"):
            code, out = self.psql("-q", "-f", ROOT / "5_database-sql-xml" / f, db=self.db_name)
            if code != 0:
                ok = False
                self.add("sql", f"load {f}", "FAIL", self.last(out, "error"))
        if ok:
            self.add("sql", "Schema 01-03 (3NF, PL/pgSQL, partitions, seed)", "PASS", f"database {self.db_name}")
        code, out = self.psql("-f", ROOT / "5_database-sql-xml" / "04_acid_selftest.sql", db=self.db_name)
        self.add("sql", "Database self-test 04", "PASS" if code == 0 else "FAIL",
                 self.last(out, "self-test") if code == 0 else self.last(out, "error") or self.last(out))

    # ---- web
    def axe(self):
        for c in (self.a.axe, os.environ.get("AXE_JS"), self.tc / "dl" / "axe.min.js", ROOT / "node_modules" / "axe-core" / "axe.min.js"):
            if c and pathlib.Path(c).is_file():
                return str(c)
        return None

    def browser_step(self, suite, step, base):
        axe = self.axe()
        if self.a.skip_browser or not axe:
            self.add(suite, step, "SKIP", "--skip-browser" if self.a.skip_browser else "axe.min.js not found (--axe)")
            return
        code, out = self.run([sys.executable, "tools/verify_noc_web.py", "--axe", axe, "--base", base,
                              "--json", self.run_dir / f"noc-{suite}.json"], timeout=1800)
        line = self.last(out, "checks passed")
        if code == 0:
            self.add(suite, step, "PASS", line)
        elif code == 2:
            self.add(suite, step, "SKIP", "no Chromium-based browser found")
        else:
            print("\n".join(ln for ln in out.splitlines() if ln.startswith("FAIL"))[-4000:])
            self.add(suite, step, "FAIL", line or f"exit {code}")

    def web(self):
        self.py_step("web", "tsc --noEmit --checkJs (+3 mutations)", "tools/check_js_types.py", needle="js type check")
        self.browser_step("web", "NOC WCAG / keyboard / live regions (file://, twin)", "file")

    # ---- live chain
    def api(self, method, path, body=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.a.http_port}{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json"})
        if os.environ.get("ECOGRID_API_TOKEN"):
            req.add_header("X-EcoGrid-Token", os.environ["ECOGRID_API_TOKEN"])
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode() or "null")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode() or "null")
            except ValueError:
                return e.code, None
        except (OSError, ValueError):
            return 0, None

    def wait(self, pred, seconds, step=0.5):
        end = time.time() + seconds
        while time.time() < end:
            try:
                if pred():
                    return True
            except (KeyError, TypeError):
                pass
            time.sleep(step)
        return False

    def state(self):
        return self.api("GET", "/api/state")[1] or {}

    def port_free(self, port, udp=False):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False
        finally:
            s.close()

    def start(self, name, argv):
        log = open(self.run_dir / f"{name}.log", "w", encoding="utf-8")
        p = subprocess.Popen([str(x) for x in argv], cwd=str(ROOT), env=self.env, stdout=log, stderr=subprocess.STDOUT)
        self.started.append(p)
        return p

    def stack(self, tag, duration):
        jb = self.java_home()
        gw = [jb / f"java{EXE}", "-cp", self.classpath(), "com.ecogrid.GatewayMain", "--http-port", self.a.http_port,
              "--state-dir", self.run_dir / f"{tag}-gw", "--web-root", ROOT / "6_noc-web",
              "--summary-file", self.run_dir / f"{tag}-summary.json"]
        if duration:
            gw += ["--duration", duration]
        if self.db_name and self.pg_jar():
            gw += ["--db-url", f"jdbc:postgresql://{self.a.pg_host}:{self.pg_port}/{self.db_name}", "--db-user", self.a.pg_user]
            if os.environ.get("PGPASSWORD"):
                gw += ["--db-password", os.environ["PGPASSWORD"]]
        g = self.start(f"{tag}-gateway", gw)
        if not self.wait(lambda: (self.api("GET", "/api/health")[1] or {}).get("status") == "UP", 40):
            return g, None
        rtu = [ROOT / "1_edge-cpp" / "build" / f"sector_sim{EXE}", "--gateway", "127.0.0.1", "--rate-hz", "10", "--ber", "0.015",
               "--sim-hour", "11", "--state-dir", self.run_dir / f"{tag}-rtu", "--quiet"]
        if duration:
            rtu += ["--duration", max(10, duration - 8)]
        return g, self.start(f"{tag}-rtu", rtu)

    def live(self):
        sim = ROOT / "1_edge-cpp" / "build" / f"sector_sim{EXE}"
        if not self.java_home() or not sim.exists() or not (ROOT / "4_middleware-java" / "build" / "classes").is_dir():
            self.add("live", "Live end-to-end chain", "SKIP", "needs the C++ and Java builds")
            return
        if not self.port_free(self.a.http_port) or not self.port_free(5001, udp=True):
            self.add("live", "Live end-to-end chain", "FAIL", f"port {self.a.http_port}/tcp or 5001/udp already in use")
            return
        duration = 90
        g, r = self.stack("e2e", duration)
        if r is None:
            self.add("live", "Gateway start", "FAIL", f"not healthy, see {self.run_dir / 'e2e-gateway.log'}")
            return
        h = self.api("GET", "/api/health")[1]
        self.add("live", "Gateway start", "PASS", f"database mode '{h.get('dbMode')}', breaker {h.get('circuitBreaker')}")
        online = self.wait(lambda: self.state()["totals"]["onlineNodes"] == 12, 30)
        s = self.state()
        self.add("live", "12 RTUs online over the noisy uplink", "PASS" if online else "FAIL",
                 f"accepted {s.get('pipeline', {}).get('accepted')} frames, FEC repaired "
                 f"{s.get('pipeline', {}).get('fecFramesRepaired')}, measured BER {s.get('pipeline', {}).get('measuredBerPercent')} %")
        for name, body, want in (
                ("Edge SIS: start F2 under LOTO", {"node": "F2", "opcode": "SET_STATE", "state": "ACTIVE", "role": "OPERATOR"}, "REJECT_MAINTENANCE_LOTO"),
                ("Edge SIS: B1 SoC floor 15 %", {"node": "B1", "opcode": "SET_TARGET_SOC", "value": 15, "role": "OPERATOR"}, "REJECT_BATTERY_DOD_LIMIT"),
                ("Edge SIS: B2 SoC floor 40 %", {"node": "B2", "opcode": "SET_TARGET_SOC", "value": 40, "role": "OPERATOR"}, "APPROVED")):
            got = ""
            for _ in range(3):
                got = (self.api("POST", "/api/command", body)[1] or {}).get("verdict", "")
                if got == want:
                    break
            self.add("live", name, "PASS" if got == want else "FAIL", got or "no verdict")
        day = time.strftime("%Y-%m-%d", time.localtime(time.time() + 3 * 86400))
        base = {"requester_id": "UOB-2024-12345", "email": "demo.student@uobabylon.edu.iq", "start_date": day, "duration": 2,
                "priority": "normal", "channels": ["dashboard"]}
        st, js = self.api("POST", "/api/reserve", dict(base, node="S1", threshold=40))
        self.add("live", "Reserve S1 40 %", "PASS" if st == 201 else "FAIL", f"HTTP {st} {((js or {}).get('receipt') or {}).get('receipt_code', js)}")
        st, js = self.api("POST", "/api/reserve", dict(base, node="F2", threshold=30))
        self.add("live", "Reserve F2 refused (LOTO)", "PASS" if st == 409 and (js or {}).get("code") == "EG001" else "FAIL", f"HTTP {st} {(js or {}).get('code')}")
        self.api("POST", "/api/chaos", {"type": "db", "enabled": True})
        opened = self.wait(lambda: self.state()["resilience"]["circuitBreaker"] == "OPEN" and self.state()["resilience"]["walPending"] > 0, 30)
        x = self.state().get("resilience", {})
        self.add("live", "Chaos #4 blackout: breaker OPEN, WAL spill", "PASS" if opened else "FAIL",
                 f"WAL {x.get('walPending')} frames in {x.get('walGroupCommits')} group commits")
        time.sleep(4)
        self.api("POST", "/api/chaos", {"type": "db", "enabled": False})
        closed = self.wait(lambda: self.state()["resilience"]["circuitBreaker"] == "CLOSED" and self.state()["resilience"]["walPending"] == 0, 45)
        x = self.state().get("resilience", {})
        self.add("live", "Chaos #4 restore: WAL drained, breaker CLOSED", "PASS" if closed else "FAIL",
                 f"{x.get('writtenReplay')} rows replayed, {x.get('duplicatesAbsorbed')} duplicates absorbed")
        print(f"  waiting for the timed run to finish (gateway --duration {duration} s) ...", flush=True)
        try:
            g.wait(timeout=duration + 60)
            r.wait(timeout=20)
        except subprocess.TimeoutExpired:
            pass
        summary = self.run_dir / "e2e-summary.json"
        if not summary.exists():
            self.add("live", "Run summary", "FAIL", "gateway summary missing")
        else:
            sm = json.loads(summary.read_text(encoding="utf-8"))
            p, res = sm["pipeline"], sm["resilience"]
            written = res["writtenLive"] + res["writtenReplay"]
            if self.db_name and res.get("dbMode") == "postgres":
                code, out = self.psql("-tAc", "select count(*), count(distinct (node_id, boot_epoch, seq_nonce)) from telemetry_readings",
                                      db=self.db_name)
                rows, distinct = (int(v) for v in out.strip().split("|")) if code == 0 else (-1, -2)
                ok = rows == distinct == written and rows >= 0.999 * p["accepted"]
                self.add("live", "Exactly-once persistence", "PASS" if ok else "FAIL",
                         f"{rows} rows = {written} written (live + WAL replay), {distinct} distinct keys, {p['accepted']} accepted")
            else:
                self.add("live", "Exactly-once persistence", "SKIP", f"in-memory store ({written} written, {p['accepted']} accepted)")
            self.add("live", "Run summary", "PASS", f"survival {p.get('frameSurvivalPct')} % at {p.get('measuredBerPercent')} % BER, "
                     f"{p.get('fecFramesRepaired')} FEC-repaired frames, {p.get('entropyAlerts')} entropy alerts")
        # browser checks against a live gateway (second stack, stopped afterwards)
        if self.a.skip_browser or not self.axe():
            self.browser_step("live", "NOC checks against the live gateway", "file")
            return
        g2, r2 = self.stack("browser", 0)
        if r2 is None:
            self.add("live", "NOC checks against the live gateway", "FAIL", "gateway did not start")
        else:
            self.wait(lambda: self.state()["totals"]["onlineNodes"] == 12, 30)
            self.browser_step("live", "NOC checks against the live gateway (SSE, strict CSP)", f"http://localhost:{self.a.http_port}")
        for p in (r2, g2):
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    p.kill()

    # ------------------------------------------------------------------------------------------ teardown
    def cleanup(self):
        for p in self.started:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    p.kill()
        if self.db_name and not self.a.keep_db:
            self.psql("-qc", f"DROP DATABASE IF EXISTS {self.db_name} WITH (FORCE)")
        if self.pg_started_here:
            self.run([self.pg_bin() / f"pg_ctl{EXE}", "-D", self.tc / "pgdata", "-m", "fast", "-w", "stop"], timeout=120, capture=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--toolchain", help="portable toolchain folder (default: ../_toolchain next to the repository)")
    ap.add_argument("--only", help="comma-separated suites: " + ",".join(SUITES))
    ap.add_argument("--quick", action="store_true", help="skip the live chain and the browser checks")
    ap.add_argument("--skip-build", action="store_true", help="reuse existing C++ / Java build outputs")
    ap.add_argument("--skip-db", action="store_true")
    ap.add_argument("--skip-browser", action="store_true")
    ap.add_argument("--keep-db", action="store_true", help="keep the scratch database for inspection")
    ap.add_argument("--axe", help="path to axe.min.js 4.x")
    ap.add_argument("--pg-host", default=os.environ.get("PGHOST", "localhost"))
    ap.add_argument("--pg-port", type=int, default=0)
    ap.add_argument("--pg-user", default=os.environ.get("PGUSER", "ecogrid"))
    ap.add_argument("--http-port", type=int, default=18443, help="gateway HTTP port for the live chain (default 18443)")
    ap.add_argument("--json", help="write the result table here")
    a = ap.parse_args()
    suites = [s.strip() for s in a.only.split(",")] if a.only else list(SUITES)
    if a.quick:
        a.skip_browser = True
        suites = [s for s in suites if s != "live"]
    bad = [s for s in suites if s not in SUITES]
    if bad:
        ap.error(f"unknown suite(s): {bad}")
    if "live" in suites and "sql" not in suites:
        a.skip_db = True

    r = Runner(a)
    t0 = time.time()
    print(f"EcoGrid Sentinel v2.1 regression runner - {sys.platform}, Python {sys.version.split()[0]}")
    print(f"  repository {ROOT}\n  toolchain  {r.tc}{'' if r.tc.is_dir() else ' (not present: PATH only)'}\n  scratch    {r.run_dir}")
    try:
        for s in suites:
            print(f"\n== {s}")
            getattr(r, s)()
    except KeyboardInterrupt:
        r.add("runner", "interrupted", "FAIL")
    finally:
        r.cleanup()
    n = {k: sum(1 for x in r.results if x["status"] == k) for k in ("PASS", "FAIL", "SKIP")}
    print(f"\n{'=' * 100}")
    w = max(len(x["step"]) for x in r.results) if r.results else 10
    for x in r.results:
        print(f"{x['status']:4s}  {x['suite']:8s} {x['step']:{w}s}  {x['detail'][:110]}")
    print(f"{'=' * 100}\n{n['PASS']} passed, {n['FAIL']} failed, {n['SKIP']} skipped in {time.time() - t0:.0f} s")
    if a.json:
        pathlib.Path(a.json).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(a.json).write_text(json.dumps({"results": r.results, "counts": n}, indent=2), encoding="utf-8")
    return 1 if n["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
