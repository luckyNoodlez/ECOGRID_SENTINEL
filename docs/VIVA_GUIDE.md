# EcoGrid Sentinel v2.1 - viva guide

A defence script for the capstone: a 10-minute live demo, then the questions examiners are most likely to ask,
course by course, with short answers and the file or test that proves each one. Every number below is produced
by a test in this repository; the command that reproduces it is given next to it.

---

## 1. Ten-minute demo

| Minute | Show | Say |
|---|---|---|
| 0-1 | `python tools/run_all_tests.py --quick` (about 20 s) | One runner, every course, PASS/FAIL table. CI runs the same runner on every push. |
| 1-3 | `run_local_demo.ps1 -OpenBrowser` (or `./run_local_demo.sh`), NOC overview | 12 RTUs send 84-byte frames over a 1.5 % BER channel; the badge says **Live gateway**. |
| 3-4 | Chaos #2: slide BER to 3 %, apply | Measured BER follows, frame survival drops along the Hamming curve; nothing unauthenticated gets in. |
| 4-5 | Chaos #3 flood | Rate-limited count jumps by thousands, the WAL stays empty, S3 raises ANOMALY_FUZZING_SPOOF. |
| 5-6 | Chaos #4 database blackout | Breaker OPEN, frames spill to the fsync'd WAL, restore: HALF_OPEN then CLOSED, WAL drains, no duplicates. |
| 6-7 | Zones page: "Start F2" and "B1 SoC 15 %" | The **RTU** refuses (REJECT_MAINTENANCE_LOTO, REJECT_BATTERY_DOD_LIMIT): safety sits at the edge. |
| 7-8 | Reserve page: book F2, then B1 at 85 % | PostgreSQL `reserve_resource()` answers EG001 / EG002; the form keeps your ID (WCAG 3.3.7). |
| 8-9 | Architecture page: run the golden-vector self-test | The browser's own AES-GCM matches the C++, Java and Python bytes, and WebCrypto. |
| 9-10 | Unplug the gateway (stop it) | The page drops to **Digital Twin** and keeps working offline, from `file://` too. |

---

## 2. Course 1 - C++ edge RTU (`1_edge-cpp/`)

**Why does the RTU, not the gateway, enforce LOTO and the 20 % SoC floor?**
Safety functions live at the lowest layer (IEC 61511, IEC 62443 defence in depth). A compromised DMZ or NOC must
not be able to start F2 or over-discharge a battery, so the Edge SIS evaluates every downlink command and answers
with a signed verdict. Proof: `sector_sim --self-test`, live checks in `run_all_tests.py` (suite `live`).

**How do you talk to real hardware? (v2.1)**
Through `IPlantBus` (`include/plant_bus.hpp`). `SimPlantBus` is the physics model used in class;
`HardwarePlantBus` reads sensors over **Modbus RTU** (`include/modbus_rtu.hpp`: CRC-16 0xA001, 3.5-character
silence, 8E1, retries, exceptions not retried) and drives the LOTO relay through the **Linux GPIO character
device** (`include/gpio_line.hpp`, uAPI v2). It fails safe: a lost sensor or a stale temperature blocks actuation,
and entering MAINTENANCE energises the lockout relay before anything else. `--plant modbus-loopback` runs the
whole RTU through a simulated RS-485 slave; the 15 plant-bus self-test cases include fault injection.

**What stops a reboot from reusing a GCM IV?**
The IV is `node || key_id || boot_epoch || seq || unix_ts`. `boot_epoch` is incremented and fsync'd before the first
frame of each boot, so `(boot_epoch, seq)` never repeats. v2.1 also persists the RTU's **downlink anti-replay
window** (fsync'd) and the gateway's epoch, so a command captured before a power cycle cannot be replayed after it.

**What is the release guard? (v2.1)**
`cmake -DECOGRID_DEV_MODE=OFF` builds an RTU with no demo key bytes in the binary; in production mode it refuses
to start without real keys. CI greps the release binary and starts it without keys to prove both.

## 3. Course 2 - information theory and coding (`2_coding-infotheory/`)

**Why Hamming(7,4) and not a stronger code?**
It corrects one bit per 7-bit codeword with a table lookup a microcontroller can afford. At p = 1.5 % frame
survival is [(1-p)^7 + 7p(1-p)^6]^96 = 64.9 % against (1-p)^384 = 0.30 % raw (about 215x). Measured live: 65-66 %.

**What does the 96 x 7 block interleaver add? (v2.1)**
Wire bit = `col * 96 + row`: consecutive wire bits belong to different codewords, so any burst of up to 96 bits
touches each codeword at most once and is fully corrected. Without it a 2-bit burst already kills a frame.

**Why compress before encrypting, and why a fixed 12-byte slot?**
Ciphertext is incompressible, and a variable length would leak which samples compressed well (a CRIME-style side
channel). The codebook id travels in the authenticated `key_id` byte, so a v2.1 frame can use a **sector codebook**
(solar, battery or filtration statistics) without any new header field.

**How does the entropy detector avoid false alarms at sunrise? (v2.1)**
It now watches six channels (temperature, power, irradiance, SoC, PM2.5, TDS) and scores **residuals** (the change
against what the physics predicts), not raw deltas, with Miller-Madow bias correction
H_MM = H + (K-1)/(2 W ln 2), W = 256. Stuck/replay < 0.35 bits, normal 1.40-3.20, fuzzing > 5.00.
Live runs at four times of day at 20 Hz raise zero false alerts; the flood's fuzzed S3 is caught.

## 4. Course 3 - internet architecture (`3_network-cisco/`)

**How do you know the ACLs do what the matrix says?**
Twice. `tools/verify_acl_matrix.py` evaluates the Cisco config as a model for all 28 flows. In v2.1
`tools/acl_netns_probe.py` compiles the same config into a stateful **nftables** ruleset, builds one Linux network
namespace per address (IPv4 and IPv6 ULA) behind a router namespace, and sends **real UDP/TCP/ICMP packets** for
every flow, including a reply on an inspected session. CI job `acl-netns-probe` runs it as root.

**Why is the RTU allowed only UDP 5001 out and 5002 in?**
Least functionality (IEC 62443 FR 5, restricted data flow): the OT zone can reach exactly one DMZ socket, and the
DMZ can push signed commands to exactly one RTU socket. Nothing in OT can reach IT.

## 5. Course 4 - Java gateway (`4_middleware-java/`)

**Why two layers of anomaly detection?**
The pre-auth guard is cheap and stops volume before crypto and disk; v2.1 tiers it (per endpoint, then per source
IP, then global) and adds a per-node bucket **after** GCM, so a spoofed `node_id` cannot spend another node's budget.
The post-auth entropy monitor sees authenticated but semantically wrong data that crypto cannot catch.

**How is exactly-once achieved?**
At-least-once delivery (priority ring + fsync'd WAL replay) plus idempotent upserts on the natural key
`(node_id, boot_epoch, seq_nonce)`. The live test counts rows = written = distinct keys after a blackout.

**Isn't an fsync per frame slow? (v2.1)**
It was: 0.95 ms per frame. **Group commit** stages records and syncs once per 64 records or 10 ms, whichever comes
first: 5,000 spilled frames now take 8 fsyncs. The 10 ms bound keeps the worst-case loss window explicit.
Proof: section `walGroupCommit` of `GatewayMain --self-test` (354 checks).

**What changes in production mode? (v2.1)**
The gateway refuses to start (exit 78) with demo keys, a short API token or no TLS keystore; it serves HTTPS from a
PKCS#12 keystore and requires `X-EcoGrid-Token` on every POST. `tools/compose_e2e.sh` proves 401/401/201 in CI.

## 6. Course 5 - database (`5_database-sql-xml/`)

**Why `FOR UPDATE` in `reserve_resource`?**
Under READ COMMITTED two operators could both read "enough left". Locking the node row serialises them; the second
sees the first booking and gets EG005. `run_local_demo.ps1` proves it with two concurrent sessions.

**How does the telemetry table stay fast after a year? (v2.1)**
`telemetry_readings` is `PARTITION BY RANGE (rtu_ts)` with one partition per UTC day plus a DEFAULT partition for
clock-skewed RTUs. The gateway calls `ensure_telemetry_partitions()` on connect and every 6 hours;
`prune_telemetry_partitions(90)` (DBA only) rolls old days up into `telemetry_hourly`, detaches and drops them,
and audits it. Queries for today never scan older days (partition pruning). The unique key had to include
`rtu_ts` (a PostgreSQL rule for partitioned tables); that is safe because `unix_ts` is inside the GCM AAD, so a
replay always carries the same timestamp. Proof: `04_acid_selftest.sql` T15-T20 (20/20), migration from a v2.0
table tested in place.

**What does XSD 1.1 add over XSD 1.0? (v2.1)**
Co-constraints between values, which XSD 1.0 cannot express: a MAINTENANCE node must be LOTO-locked, node
addresses must sit inside their zone's subnet, service bindings must not collide, and so on (11 `xs:assert`s).
`tools/verify_xsd11.py` applies 16 mutations that XSD 1.0 accepts and checks that XSD 1.1 rejects each one.

## 7. Course 6 - web (`6_noc-web/`)

**How does the page work from `file://`?**
Every script is a classic script that attaches to `window`; the Digital Twin re-implements the codec and the SIS
in JavaScript and is checked against the same golden vectors as C++, Java and Python.

**Without a build step, how do you catch type errors? (v2.1)**
JSDoc plus `6_noc-web/types/ecogrid-globals.d.ts`, checked by `tsc --noEmit --checkJs`. The gate proves itself by
injecting three mistakes (a misspelled API, a string passed to `crc32`, a non-existent meter property) and
requiring all three to fail.

**How is accessibility tested beyond axe? (v2.1)**
`tools/verify_noc_web.py` presses Tab through every page and requires every control once, in DOM order, with a
visible focus ring that is not hidden behind sticky content (WCAG 2.4.7, 2.4.11), Shift+Tab in reverse and the skip
link first; live regions must be polite, declared in the static HTML and quiet while idle. That last check found a
real bug: the overview's "updated hh:mm:ss" line re-announced every second; it is now `aria-live="off"`.

---

## 8. Numbers to remember

| | |
|---|---|
| Frame | 48 B authenticated -> 84 B on the wire (96 Hamming codewords, 96 x 7 interleaved) |
| Survival at 1.5 % BER | 64.9 % with FEC (measured about 65 %), 0.30 % without |
| Golden vectors | 15 frames + NIST AES-256 / GCM TC16, identical in C++, Java, Python, JavaScript |
| Gateway self-test | 354 checks |
| Database self-test | 20 assertions (ACID, LOTO, DoD, audit, partitions, retention, privileges) |
| ACL flows | 28, modelled and sent as real packets |
| Browser | 4 pages x 2 widths x 2 themes, 0 axe violations; keyboard and live-region checks on every page |
