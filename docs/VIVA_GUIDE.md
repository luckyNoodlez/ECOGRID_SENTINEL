# EcoGrid Sentinel v2.1 - viva guide

A defence script for the capstone: a 10-minute live demo, then the questions examiners are most likely to ask,
course by course, with short answers and the file or test that proves each one. Every number below is produced
by a test in this repository; the command that reproduces it is given next to it. Generated code artifacts
mechanically proven; entropy calibration and physics residual model are hand-tuned. Authorship matrix, STRIDE /
IEC 62443 gap table and the pre-exam audit: [`SECURITY_AND_AUTHORSHIP.md`](SECURITY_AND_AUTHORSHIP.md),
[`PRE_EXAM_AUDIT.md`](PRE_EXAM_AUDIT.md).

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
The IV is 12 B (96 bits): `node(1) || key_id[3:0](1) || boot_epoch(2) || seq(4) || unix_ts(4)`, all taken from the
16 B authenticated header (magic 2 + ver_flags 1 + node 1 + epoch 2 + seq 4 + ts 4 + payload_len 1 + key_id 1).
`boot_epoch` is incremented and fsync'd (tmp + fsync + atomic rename) before the daemon starts, so before the first
frame with seq 0, and `(boot_epoch, seq)` never repeats. It is fail-closed: a failed write or fsync, or an epoch file
that exists but is corrupt, stops the RTU with exit 2 instead of restarting at epoch 1 (the gateway does the same). v2.1 also persists the RTU's **downlink anti-replay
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
against what the physics predicts), not raw deltas, with Miller-Madow bias correction.
Stuck/replay < 0.35 bits, normal 1.40-3.20, fuzzing > 5.00.
Live runs at four times of day at 20 Hz raise zero false alerts; the flood's fuzzed S3 is caught.

*The exact scoring (`EntropyMonitor.java`):*
- **Channels per node, by sector.** Solar nodes have TEMP, POWER and IRRADIANCE. Battery nodes have TEMP, POWER and SoC. Filtration nodes have TEMP, POWER, PM2.5 and TDS.
- **One residual per channel.** Each channel gets its own residual and its own window:
  - First order, `r = x_t - x_(t-1)`, for TEMP, POWER, PM2.5 and TDS.
  - Second order, `r = x_t - 2x_(t-1) + x_(t-2)`, for irradiance and SoC. This cancels linear ramps such as sunrise or steady charging.
- **Bins and window.** The residual is rounded to the channel's bin width (8 W/m2 for irradiance, 2 for PM2.5, 1 otherwise). It is then quantised into **K = 64 bins** as `(r + 32) mod 64`, over a sliding window of **W = 256** samples. A channel is not scored until it has 64 samples.
- **Bias correction.** H_MM = H_plugin + (K_hat - 1) / (2 n ln 2). Here K_hat is the number of *occupied* bins and n is the number of samples in the window (at most 256).
- **Node verdict.**
  - FUZZING if *any* channel exceeds 5.00 bits. Uniform noise fills all 64 bins, which gives about 6 bits.
  - STUCK/REPLAY only if *every* stuck-eligible channel (TEMP, POWER, PM2.5) is below 0.35 bits. A genuinely steady temperature next to a live current is therefore not a false alarm.

*Why a stale replay collapses.* A cloned or compromised RTU that keeps re-signing one frozen snapshot with fresh sequence numbers gets past GCM and the anti-replay window, because every frame is new and validly signed. Its values never change, though. So every residual is 0, all 256 symbols land in bin 32, K_hat = 1, and H_MM = 0 + 0 = 0 bits, below 0.35.

In general, a residual that is roughly Gaussian with standard deviation sigma (in bins) has entropy H ≈ log2(sigma) + log2(sqrt(2 pi e)) ≈ log2(sigma) + 2.05 bits. The normal band 1.40-3.20 corresponds to sigma ≈ 0.65-2.2 bins. When a replay freezes the values, sigma goes to 0, so the entropy falls far below the stuck line.

An exact byte-for-byte replay of an old frame never reaches this stage: the 64-slot anti-replay window drops it.

## 4. Course 3 - internet architecture (`3_network-cisco/`)

**How do you know the ACLs do what the matrix says?**
Twice. `tools/verify_acl_matrix.py` evaluates the Cisco config as a model for all 28 flows. In v2.1
`tools/acl_netns_probe.py` compiles the same config into a stateful **nftables** ruleset, builds one Linux network
namespace per address (IPv4 and IPv6 ULA) behind a router namespace, and sends **real UDP/TCP/ICMP packets** for
every flow, including a reply on an inspected session. CI job `acl-netns-probe` runs it as root.

**How do you know the probe itself can fail? (v2.1)**
It includes negative tests. After the 28 flows pass, the probe loads deliberately broken rulesets into the same firewall namespace, and verification must fail for each one:
- **N1** inserts an overly broad permit (RTU B1 -> PostgreSQL, any port) ahead of the zone-pair rules. T05 must turn into a live ALLOW against an expected DENY.
- **N2** deletes the stateful `established,related` return path. T10's reply from RTU B1 to the gateway must be dropped.

A sabotage the probe does not notice counts as a failure and fails the CI job. After each sabotage the clean ruleset is reloaded and the flow re-probed, to show the firewall is back to the expected verdict. The report prints "2/2 negative tests" next to "28/28 flows".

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
It was: about 0.8-0.95 ms per frame on the demo laptop's SSD, one fsync per spilled frame. **Group commit** stages
records and wakes the committer at 64 records or 10 ms, whichever comes first. The bound: **<= 10 ms wakeup
trigger at nominal rate; unbounded up to the current global flush size during bursts** (measured 3, 5 and 8 fsyncs
across 5,000-frame replay runs, ~625-1,667 frames/flush). Proof: section `walGroupCommit` of `GatewayMain --self-test` (358 checks).

*The exact batching (`CircuitBreakerAndWal.DiskWal`):*
- **One global queue.** There is a single staging list for the whole gateway, not one per node. Spilled frames from all 12 RTUs join it in arrival order, so the WAL replays in arrival order.
- **When the committer wakes.** The first staged frame starts a 10 ms clock. The committer thread wakes when 64 frames are staged *or* that clock expires.
- **What one fsync covers.** When the committer wakes, it takes **everything** staged at that moment and writes it with **one** write plus **one** fsync. The 64 is a wake-up trigger, not a cap on the group.
- **Backpressure.** If 4,096 frames pile up, the producing thread flushes them itself.
- **Steady load.** Below 6,400 frames/s, the 10 ms timer fires first, so there are at most 100 fsyncs per second whatever the rate. Above that, every fsync carries at least 64 frames.
- **Burst (the self-test).** The test pushes 5,000 frames in about 3-10 ms while one fsync takes about 0.8 ms, so frames keep arriving while each sync runs and the next one takes all of them. Three runs gave **3, 5 and 8 fsyncs**, with the largest group between 909 and 2,774 frames, against 5,000 fsyncs in v2.0.
- **Exact count.** The count depends on disk and scheduler timing, so the test does not assert an exact number. It requires at most 5,000 / 8 = 625 fsyncs, every record read back intact (CRC-32), and arrival order preserved.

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

**Who actually enforces safety: the browser, the gateway or the RTU?**
The **C++ edge RTU is the only authoritative safety enforcement point.** It checks every authenticated downlink command, including LOTO, the 20 % SoC floor, the thermal limits and the operator role, before it touches the plant bus. It returns its verdict in a signed ACK. Its plant bus is fail-safe: a LOTO line that cannot be read counts as locked.

The **JavaScript Digital Twin is a read-only offline simulation**:
- It has no network path to any RTU and cannot actuate anything.
- When a gateway is reachable, the page does not consult it at all: commands are POSTed to `/api/command`, and the verdict shown is the one from the RTU's signed ACK.
- In `file://` mode it only simulates the same rules in browser memory, for teaching and demos.
- The Java `evaluateEdgeSis` is likewise a mirror used for tests and previews; its own comment says the RTU is authoritative.

Keeping all three copies equal to the golden vectors stops the simulation from drifting away from the real rules. It does not move authority off the RTU.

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
| Header and IV | 16 B AAD header (2+1+1+2+4+4+1+1); 12 B / 96-bit IV (1+1+2+4+4); CRC-32 over bytes 0..43 (44 B) |
| Golden vectors | 15 frame vectors + 3 entropy vectors + 3 standard checks (FIPS-197 AES-256, GCM TC16, CRC-32), identical in C++, Java, Python, JavaScript |
| Gateway self-test | 358 checks |
| Database self-test | 20 assertions (ACID, LOTO, DoD, audit, partitions, retention, privileges) |
| ACL flows | 28, modelled and sent as real packets |
| Browser | 4 pages x 2 widths x 2 themes: 0 axe violations (axe-core 4.14.1, tags wcag2a/aa, wcag21a/aa, wcag22aa, best-practice) + automated keyboard/live-region checks; conformance not formally certified |
| Security levels | design target SL-3 (OT, DMZ) and SL-2 (IT); not assessed or certified against IEC 62443-3-3 |
