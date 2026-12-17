# EcoGrid Sentinel v2.1

[![ci](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

**Distributed SCADA & microgrid resilience platform for the 12-node HelioGrid Campus Microgrid
(University of Babylon, Hillah campus pilot). One capstone that joins six courses.**

**Thesis.** Safety and integrity in a small OT microgrid can be enforced at the edge and proven end to end: every
frame is authenticated, error-corrected and replay-checked from the RTU to the database, and every physical
interlock is decided by the RTU itself. One XML source of truth and one set of golden vectors keep four
implementations byte-identical, and each claim is tied to an automated test that CI re-runs on every push.
Authorship, scope of proof and the STRIDE / IEC 62443 gap table: [`docs/SECURITY_AND_AUTHORSHIP.md`](docs/SECURITY_AND_AUTHORSHIP.md);
pre-exam code audit with file:line references: [`docs/PRE_EXAM_AUDIT.md`](docs/PRE_EXAM_AUDIT.md).

| # | Course | Folder | What it contributes |
|---|--------|--------|---------------------|
| 1 | Programming in C++ | [`1_edge-cpp/`](1_edge-cpp) | Multithreaded RTU daemon for all 12 field nodes: physics, frame codec, AES-256-GCM, Hamming(7,4), RF noise, **Edge SIS** interlocks |
| 2 | Information Theory & Coding | [`2_coding-infotheory/`](2_coding-infotheory) | Canonical Huffman codebook, Hamming BER curves, Miller-Madow entropy detector, reference codec in Python |
| 3 | Internet Architecture | [`3_network-cisco/`](3_network-cisco) | IEC 62443 zones & conduits, dual-stack IPv4 + IPv6 ULA Cisco ZBFW/ACL config, conduit test matrix |
| 4 | OOP with Java | [`4_middleware-java/`](4_middleware-java) | DMZ gateway: 4-stage ingest pipeline, circuit breaker + crash-safe WAL, REST/SSE NOC bridge |
| 5 | Database Systems | [`5_database-sql-xml/`](5_database-sql-xml) | PostgreSQL 16 3NF schema, ACID PL/pgSQL functions, JSONB audit triggers, XSD-validated XML manifest, XPath |
| 6 | Webpage Design | [`6_noc-web/`](6_noc-web) | HelioGrid_Web upgraded into a NOC tested against WCAG 2.2 AA (automated, not certified): live SSE or in-browser Digital Twin, Chaos Engineering bar, trade-off modals |

Everything is generated from one source of truth (`5_database-sql-xml/xml/campus_microgrid.xml`) and checked
against one set of golden vectors in **C++, Java, Python and JavaScript**: `shared/test_vectors.json` holds
**15 frame vectors (V01-V15) + 3 entropy vectors + 3 standard checks** (FIPS-197 AES-256, GCM test case 16, CRC-32
check value). Generated code artifacts are mechanically proven by those tests; entropy calibration and the physics
residual model are hand-tuned.

**v2.1 hardening** (each item landed with its own regression test): durable downlink anti-replay, release builds
without demo keys and a fail-fast production mode (PKCS#12 TLS, API token), a 96 x 7 burst interleaver, sector
Huffman codebooks and diagnostic fragments (protocol minor 2), tiered pre-auth buckets, multi-channel residual
entropy, XSD 1.1 co-constraints, ACLs proven with real packets in Linux namespaces, WAL group commit, a hardware
plant bus (Modbus RTU + GPIO LOTO), daily table partitions with retention, typed NOC scripts, keyboard and
live-region checks, one cross-platform test runner and GitHub Actions CI. The defence script is
[`docs/VIVA_GUIDE.md`](docs/VIVA_GUIDE.md).

![NOC overview in Digital Twin mode](docs/img/noc-overview.png)

---

## 1. Quick start

### One command, any OS

```bash
python tools/run_all_tests.py            # Windows, Linux, macOS, WSL; --quick skips the live chain and browser
./run_local_demo.sh                      # same runner from bash
```

Every suite whose tools are installed runs (SSOT and XSD 1.1, ACLs, C++, Java, PostgreSQL, `tsc --checkJs`,
headless WCAG/keyboard checks, and the live RTU -> gateway -> PostgreSQL chain with Edge SIS, reservations and a
database blackout); missing tools are reported SKIP, never PASS. `--only cpp,java` picks suites, `--json` saves the table.

### One command with the scripted demo (Windows, no Docker needed)

```powershell
powershell -ExecutionPolicy Bypass -File .\run_local_demo.ps1
```

It builds and tests every course, runs the live chain *C++ RTU -> UDP -> Java gateway -> PostgreSQL*, drives the
scripted scenario (Edge SIS rejects, ACID reservations, flood attack, database blackout) and finishes with the
headless-browser WCAG checks of the NOC, offline and live. It prints a PASS/FAIL table and exits non-zero on any failure.

| Switch | Effect |
|---|---|
| `-OpenBrowser` | leave the stack running and open the NOC at `http://localhost:8443/` |
| `-KeepRunning` | leave gateway + RTU running after the checks |
| `-SkipDb` | gateway uses its in-memory store (no PostgreSQL) |
| `-SkipBrowser` | skip the headless browser checks (they take a few minutes) |
| `-SkipBuild` | reuse the existing C++ and Java build outputs |
| `-Toolchain D` | portable toolchain folder (default `..\_toolchain`) |

Tools are taken from `PATH` or from a portable toolchain folder next to the repository containing any of
`jdk\` (17+), `apache-maven-*\`, `cmake\`, `w64devkit\` (g++), `python\tools\` (3.10+), `pgsql\` + `pgdata\`
(PostgreSQL 16) and `dl\axe.min.js` (axe-core 4.x, for the WCAG checks). Edge or Chrome is used headless.

### Just the NOC, offline

Double-click **`6_noc-web/index.html`**. With no gateway reachable it runs the deterministic Digital Twin in the
browser: the same codec (AES-256-GCM, Hamming(7,4), Huffman, CRC-32), the same Edge SIS and the same chaos
scenarios as the real stack. The badge in the header says **Digital Twin** or **Live gateway**.

### Docker (all four zones)

```bash
docker compose up --build        # db (10.0.3.20) + gateway (10.0.1.254 / 10.0.2.10 / 10.0.3.10) + rtu (10.0.1.10) + noc-web (10.0.3.30)
# NOC: http://localhost:8443  (served by the gateway)   or   http://localhost:8080  (IT-zone nginx)
docker compose down -v
```

Each image runs its own self-test during the build; a failing test fails the build. `docker-compose.prod.yml`
adds the production overlay (release RTU without demo keys, PKCS#12 TLS, API token, secrets from files) and
refuses to render without them. `tools/compose_e2e.sh` starts both stacks and checks them end to end; the CI job
`compose-e2e` runs it on every push (Docker is not needed on your own machine for anything else).

### Manual

```bash
python tools/sync_topology.py                     # regenerate C++/Java/SQL/JS + golden vectors from the XML
cmake -S 1_edge-cpp -B 1_edge-cpp/build && cmake --build 1_edge-cpp/build
1_edge-cpp/build/test_vectors_cpp shared/test_vectors.json
cd 4_middleware-java && mvn verify && cd ..       # builds target/ecogrid-gateway.jar and runs --self-test
psql -d ecogrid -f 5_database-sql-xml/01_schema_3nf.sql -f 5_database-sql-xml/02_procs_triggers.sql -f 5_database-sql-xml/03_seed_topology.sql
java -jar 4_middleware-java/target/ecogrid-gateway.jar --db-url jdbc:postgresql://localhost:5432/ecogrid --db-user ecogrid
1_edge-cpp/build/sector_sim --gateway 127.0.0.1 --ber 0.015
```

---

## 2. Architecture

```mermaid
flowchart LR
  subgraph OT["ZONE_OT  VLAN 10  10.0.1.0/24  fd00:ec0:1::/64  target SL-3"]
    RTU["sector_sim (C++17)<br/>12 RTUs S1-S4 B1-B4 F1-F4<br/>Edge SIS: LOTO, SoC &ge; 20 %, thermal, role"]
    PLANT["IPlantBus<br/>sim | Modbus RTU + GPIO LOTO"]
    PLANT --- RTU
  end
  subgraph DMZ["ZONE_DMZ  VLAN 20  10.0.2.0/24  target SL-3"]
    GW["GatewayMain (Java 17)<br/>1 tiered pre-auth buckets + anti-replay<br/>2 interleave/Hamming, CRC-32, AES-256-GCM, Huffman<br/>3 multi-channel Miller-Madow entropy<br/>4 breaker + ring + group-commit WAL"]
  end
  subgraph IT["ZONE_IT  VLAN 30  10.0.3.0/24  target SL-2"]
    DB[("PostgreSQL 16<br/>3NF, daily partitions,<br/>ACID functions, JSONB audit")]
    NOC["NOC web, 4 pages<br/>live SSE or Digital Twin"]
  end
  RTU -- "UDP 5001: 84 B frames, 1.5 % BER" --> GW
  GW -- "UDP 5002: signed commands" --> RTU
  GW -- "JDBC 5432" --> DB
  NOC -- "HTTPS 8443: REST + SSE, token" --> GW
```

```text
 ZONE_OT  VLAN 10  10.0.1.0/24  fd00:ec0:1::/64  SL-T 3      ZONE_DMZ  VLAN 20  10.0.2.0/24  SL-T 3        ZONE_IT  VLAN 30  10.0.3.0/24  SL-T 2 (targets)
 +----------------------------------------+   UDP 5001     +---------------------------------------+  TCP 5432  +---------------------------+
 | sector_sim (C++17)  12 RTU threads     | -------------> | GatewayMain (Java 17)                 | ---------> | PostgreSQL 16  10.0.3.20  |
 |  S1-S4 solar 135 kWp  B1-B4 250 kWh    |  84 B frames   |  Stage 1 PreAuthGuard (token bucket,  |  JDBC      |  3NF + PL/pgSQL + audit   |
 |  F1-F4 filtration 120 kW (F2 LOTO)     |  1.5 % BER     |          64-bit anti-replay window)   |            +---------------------------+
 |  Edge SIS: LOTO, SoC >= 20 %, thermal, | <------------- |  Stage 2 Hamming -> CRC -> GCM -> Huff|  TCP 8443  +---------------------------+
 |  role check  (decides every command)   |   UDP 5002     |  Stage 3 Miller-Madow entropy         | <--------- | NOC web  10.0.3.30        |
 +----------------------------------------+  signed cmds   |  Stage 4 breaker + ring + fsync WAL   |  REST/SSE  |  4 pages, Digital Twin    |
                                                           |  NocHttpBridge  /api/*  (CSP, CORS)   |            +---------------------------+
                                                           +---------------------------------------+
```

The firewall rules for these conduits are in `3_network-cisco/cisco_ios_acls.cfg` (IPv4 + IPv6 ULA, zone-based
firewall with stateful inspection) and are checked flow by flow in `3_network-cisco/verification_matrix.md`
(28 flows, generated and verified by `tools/verify_acl_matrix.py`). The diagram is `3_network-cisco/topology_diagram.svg`.

### 2.1 Canonical model (single source of truth)

`campus_microgrid.xml` is validated against `microgrid_schema.xsd` (XSD 1.0, `xs:unique` on node id/code and IPs,
`xs:key`/`xs:keyref` from node to zone). `tools/sync_topology.py` generates from it:
`1_edge-cpp/include/topology_generated.hpp`, `4_middleware-java/.../CodebookV1.java`, `5_database-sql-xml/03_seed_topology.sql`,
`6_noc-web/js/topology.generated.js` and `shared/test_vectors.json`. `--check` fails if any generated file is stale.

| Nodes | IDs | Rating | Safety limits |
|---|---|---|---|
| SolarBank S1-S4 | 0-3 | 135.0 kWp each (540 kWp) | max 68.0 C |
| BatteryVault B1-B4 | 4-7 | 250.0 kWh each (1,000 kWh) | max 50.0 C, **SoC >= 20 % (DoD <= 80 %)** hard interlock |
| FiltrationBay F1-F4 | 8-11 | 120.0 kW each | max 52.0 C, PM2.5 <= 180 ug/m3, TDS <= 350 ppm; **F2 starts in MAINTENANCE, LOTO locked** |

---

## 3. Wire format and pipeline

```text
5 x int16 sample -> quantize/delta (key frame every 8) -> static canonical Huffman (raw if >= 10 B)
  -> fixed 12 B zero-padded slot -> AES-256-GCM (AAD = header bytes 0..15, 16 B tag) -> CRC-32 (IEEE 802.3)
  -> RtuFrame48 (48 B) -> Hamming(7,4): 96 nibbles -> 84 B -> RF noise injector -> sendto() UDP 5001
```

`RtuFrame48` is `#pragma pack(push, 1)` with `static_assert(sizeof(RtuFrame48) == 48)`; all fields big-endian.
**Protocol minor 2 (v2.1):** the 96 Hamming codewords are block-interleaved 96 x 7 (wire bit = column x 96 + row), so
any burst of up to 96 bits hits each codeword once and is repaired; `key_id[7:4]` names the Huffman codebook
(generic or the sector's own); payloads starting `0xDF` are diagnostic fragments (9 bytes each, up to 15) that the
gateway reassembles. Minor 1 (v2.0) frames are still accepted.

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0x00 | 2 | `magic_be` | 0x4847 ("HG") |
| 0x02 | 1 | `ver_flags` | [3:0] protocol minor (1 v2.0, 2 v2.1); 0x10 COMPRESSED, 0x20 CRITICAL, 0x40 CMD_FRAME, 0x80 INTERLOCK_VIOLATION |
| 0x03 | 1 | `node_id` | 0..11 |
| 0x04 | 2 | `boot_epoch_be` | persisted reboot counter: no GCM IV reuse, no DB key collision after a reboot |
| 0x06 | 4 | `seq_nonce_be` | per-boot sequence number |
| 0x0A | 4 | `unix_ts_be` | seconds |
| 0x0E | 1 | `payload_len` | 1..12 |
| 0x0F | 1 | `key_id` | [3:0] 1 uplink, 2 downlink; [7:4] Huffman codebook id (v2.1) |
| 0x10 | 12 | `ciphertext` | fixed slot: length of the ciphertext leaks nothing |
| 0x1C | 16 | `gcm_tag` | |
| 0x2C | 4 | `crc32_be` | over bytes 0..43 (44 B = header + ciphertext + tag) |

**Header (AAD) = 16 B** = magic 2 + ver_flags 1 + node_id 1 + boot_epoch 2 + seq_nonce 4 + unix_ts 4 + payload_len 1 +
key_id 1. **Frame = 48 B** = 16 header + 12 ciphertext + 16 tag + 4 CRC. The CRC is computed after sealing and checked
on receive right after the Hamming decode, before anti-replay and GCM: it catches Hamming mis-corrections (2+ bit
errors in one codeword) before any key is used, and separates channel damage from tampering.

**96-bit (12 B) GCM IV** = `node_id(1) || key_id[3:0](1) || boot_epoch(2) || seq_nonce(4) || unix_ts(4)` (only the key
nibble enters the IV; the codebook nibble is authenticated through the AAD), rebuilt identically by
C++, Java and JavaScript from the authenticated header, so it is never transmitted separately and never repeats
while `(boot_epoch, seq_nonce)` does not.

**Why noise is injected in the application:** the OS UDP checksum would silently drop a corrupted datagram
before Java could repair it, so the RTU flips bits *after* Hamming encoding and *before* `sendto()`.

### 3.1 Equations used (and where they are verified)

| Quantity | Formula | Value at the default point |
|---|---|---|
| Frame survival with Hamming(7,4) | P = [(1-p)^7 + 7p(1-p)^6]^96 | p = 1.5 %: **64.90 %** (measured live: 64.2 %) |
| Frame survival raw (384 bits) | P = (1-p)^384 | p = 1.5 %: **0.30 %**, so FEC gives ~215x |
| Huffman efficiency | L - H(X) | 3.3430 - 3.2959 = 0.047 bit/symbol; 2.44x compression (clear sky), 2.62x (dust) |
| Miller-Madow entropy | H_MM = H_plugin + (K_hat - 1) / (2 W ln 2), K = 64 bins, W = 256 | < 0.35 stuck/replay, [1.40, 3.20] normal, > 5.00 fuzzing |
| Token bucket | tokens = min(150, tokens + 100 * dt); admit if tokens >= 1 | 100 msg/s per RTU, burst 150 |
| Anti-replay | 64-slot sliding bitmap per (node_id, boot_epoch) | committed only after the GCM tag verifies |

Full tables (BER 0.5-5 %, Monte Carlo with real AES-GCM + CRC, entropy classes): [`2_coding-infotheory/benchmarks.md`](2_coding-infotheory/benchmarks.md).

### 3.2 Gateway stages (Java, `4_middleware-java`)

1. **Pre-auth ingress guard** (`security/PreAuthGuard.java`): length check, tiered token buckets (per source endpoint,
   then per source IP, then global; v2.1) and header sanity *before* anything touches the WAL, so a 10,000 msg/s flood
   cannot poison disk recovery. After GCM a per-node bucket charges the authenticated node, so a forged `node_id`
   cannot spend another RTU's budget.
2. **FEC and crypto** (`codec/WireCodec.java`): de-interleave + Hamming(7,4) decode (single-bit repair per codeword) -> CRC-32 ->
   anti-replay check -> AES-256-GCM verify/decrypt (a fresh `Cipher` per frame) -> Huffman decode -> anti-replay commit.
3. **Semantic entropy** (`security/EntropyMonitor.java`): per-node Miller-Madow estimate over the last 256 samples of six
   channels (temperature, power, irradiance, SoC, PM2.5, TDS; v2.1), scored on residuals against the physics so sunrise
   and load steps do not alarm.
4. **Circuit breaker + WAL** (`resilience/CircuitBreakerAndWal.java`): CLOSED -> OPEN after 5 failed batches, 5 s
   cool-down -> HALF_OPEN probe. 16,384-slot priority ring (CRITICAL frames are never dropped) spills to a crash-safe
   WAL of `[4 B length | 48 B frame | 4 B CRC-32]` records, group-committed: the committer wakes within **<= 10 ms** (or at 64 staged records) at nominal rate, but each fsync takes everything staged, so during bursts a flush is unbounded up to the current global stage (measured 3, 5 and 8 fsyncs across 5,000-frame replay runs, ~625-1,667 frames per flush; v2.1);
   recovery drains 70 % live / 30 % replay into
   idempotent upserts keyed on `(node_id, boot_epoch, seq_nonce)`, so replay is exactly-once.

Downlink commands (`/api/command`, chaos) are AES-GCM frames on UDP 5002 with key 2. **The RTU's Edge SIS decides**
(APPROVED, REJECT_MAINTENANCE_LOTO, REJECT_BATTERY_DOD_LIMIT, REJECT_THERMAL_OVERLOAD, REJECT_UNAUTHORIZED_ROLE) and
answers with a signed ACK; the gateway retries up to 4 times because ACKs cross the same noisy channel.

---

## 4. Database (Course 5)

PostgreSQL 16, one dialect everywhere (schema, functions, JDBC, Docker). T-SQL equivalents are noted in comments.

* `01_schema_3nf.sql`: `zones`, `nodes`, `safety_limits`, `telemetry_readings` (unique `(node_id, boot_epoch, seq_nonce)`),
  `allocations`, `security_anomalies`, `audit_logs` (JSONB), views for the NOC.
* `02_procs_triggers.sql`: `ingest_telemetry_batch(jsonb)` (`ON CONFLICT DO NOTHING`), `ingest_anomaly_batch(jsonb)`,
  `reserve_resource(...)` with a `FOR UPDATE` lock on the node row and the business rules as SQLSTATEs:
  **EG001** LOTO, **EG002** battery DoD > 80 %, **EG003** ceiling, **EG004** critical needs SMS, **EG005** slot over-booked,
  **EG404** unknown node, **EG422** bad input; JSONB audit triggers; least-privilege roles.
* **v2.1 partitioning:** `telemetry_readings` is `PARTITION BY RANGE (rtu_ts)`, one partition per UTC day plus DEFAULT
  for skewed clocks. `ensure_telemetry_partitions()` (called by the gateway on connect and every 6 h) creates the next
  days and moves stray DEFAULT rows; `prune_telemetry_partitions(90)` (DBA only) rolls old days into `telemetry_hourly`,
  detaches, drops and audits them. A v2.0 table is migrated in place when `01_schema_3nf.sql` runs again.
* `03_seed_topology.sql`: generated from the XML. `04_acid_selftest.sql`: 20 assertions in one rolled-back transaction.
* `xml/microgrid_schema_v11.xsd`: XSD 1.1 override with 11 `xs:assert` co-constraints (LOTO state, subnets, port bindings).
* `xml/xpath_queries.md`: 20 XPath audit queries, each answer checked by `tools/verify_xpath.py`.

---

## 5. NOC web (Course 6)

`6_noc-web/` keeps HelioGrid_Web's structure, branding (`UOB-2024-12345`, `@uobabylon.edu.iq`), `<meter>` gauges,
skip link, landmarks and theme toggle, and adds:

* **Dual-mode data source** (`js/app.js`): probes `/api/health`; if the gateway answers it streams `/api/stream` (SSE),
  otherwise it runs `window.EcoGridDigitalTwin` (`js/codec-twin.js`, a classic script, so it works from `file://`).
* **Chaos Engineering bar** (`js/chaos-and-modals.js`): #1 dust storm, #2 BER slider 0-5 % (default 1.5 %),
  #3 10,000 msg/s flood + fuzzing, #4 database blackout. Each sends a signed command to the RTU (or the twin).
* **(i) trade-off modals**: 8 accessible `<dialog>`s (dust, FEC, flood, breaker, Huffman, GCM, entropy, SIS) with
  comparison tables; focus moves in and returns to the opener, Escape closes.
* **Edge SIS test panel** on `zones.html`, **validated reservation form** on `reserve.html` (live: PostgreSQL receipt
  `EG-...`; offline: same rules in the browser, `LOCAL-...` receipt in localStorage), **in-browser golden-vector
  self-test** and the WCAG 2.2 accordion on `architecture.html`.
* Strict CSP when served by the gateway (`script-src 'self'`, no inline script or style).

`tools/verify_noc_web.py` drives Edge/Chrome headless over the DevTools protocol (standard library only) and fails on
any axe-core WCAG 2.0/2.1/2.2 A/AA violation, console error, CSP violation or horizontal overflow, at 375 px and 1280 px,
light and dark, then exercises every chaos trigger, every modal, the SIS tests, the reservation rules and the codec.
v2.1 adds keyboard checks on every page (Tab reaches every control once in DOM order, visible focus ring, never hidden
behind sticky content, Shift+Tab, skip link first) and live-region checks (polite, declared in the static HTML,
quiet while idle). WCAG status: **0 axe violations** (axe-core 4.14.1 locally, latest 4.x in CI; rule tags
`wcag2a, wcag2aa, wcag21a, wcag21aa, wcag22aa, best-practice`) **+ automated keyboard/live-region checks;
conformance not formally certified** (no manual screen-reader audit). `tools/check_js_types.py` runs `tsc --noEmit --checkJs` over the scripts with
`types/ecogrid-globals.d.ts` and proves the gate by injecting three mistakes.

---

## 6. Verification record (v2.1, 2026-12-16, Windows 11, JDK 21, g++ 16, PostgreSQL 16.15, Edge headless)

Produced by `python tools/run_all_tests.py` (24 passed, 0 failed; the nftables probes need Linux root and run in CI).
Generated code artifacts mechanically proven; entropy calibration and physics residual model are hand-tuned.

| Check | Result |
|---|---|
| XML vs XSD 1.0 + XSD 1.1, generated files up to date (`sync_topology.py --check`) | pass, also on an LF-only checkout |
| XSD 1.1 co-constraints (`verify_xsd11.py`: 16 mutations XSD 1.0 accepts) | **18/18** |
| XPath audit queries (`verify_xpath.py`) | **20/20** |
| Python reference codec (`entropy_and_fec_lab.py selftest`: NIST AES-256 + GCM, Hamming, 300 interleaved bursts) | pass |
| C++ golden vectors (`test_vectors_cpp`) | **15/15** frames + 3/3 entropy vectors |
| C++ RTU daemon self-test (durable anti-replay, plant bus, Modbus, GPIO fail-safe) | pass, 0 failures |
| Cisco conduit matrix (`verify_acl_matrix.py`) / real packets in namespaces (`acl_netns_probe.py`, CI) | **28/28** flows + 2/2 negative tests (broken rules caught) |
| Java gateway self-test (`--self-test`, run by `mvn verify`) | **358/358** |
| PostgreSQL self-test (`04_acid_selftest.sql`: ACID, LOTO, DoD, audit, partitions, retention, privileges) | **20/20**, v2.0 table migrated in place |
| `tsc --noEmit --checkJs` over the NOC scripts | 0 diagnostics, 3/3 injected mistakes caught |
| NOC offline (`file://`, twin): 16 page/viewport/theme runs + 62 behaviour, keyboard and live-region checks | **78/78**, 0 axe violations, 0 console errors |
| Live RTU -> gateway -> PostgreSQL: Edge SIS (LOTO, SoC floor, approve), reservations 201/409, DB blackout, WAL drain | pass; 4,519 rows = 4,519 written = 4,519 accepted, no duplicate keys |
| Frame survival on the live channel | 65.5 % at 1.45 % measured BER (theory 64.9 % at 1.5 %) |
| NOC live (gateway, strict CSP, SSE, PostgreSQL): 16 runs + 63 checks | **79/79** |
| Browser codec vs golden vectors, pure-JS AES-GCM vs WebCrypto | 15/15 frames, 142/142 checks, byte-identical |

The only browser network notes are expected and reported separately: the offline probe of `localhost:8443/api/health`
when no gateway runs, and the deliberate 409 of the EG005 over-booking test.

---

## 7. Viva guide (short answers)

The full defence script, with a 10-minute demo plan and v2.1 questions per course, is [`docs/VIVA_GUIDE.md`](docs/VIVA_GUIDE.md).

**Why Hamming(7,4) and not a stronger code?** It corrects any single bit per 7-bit codeword with a decoder a
microcontroller runs in a table lookup. At 1.5 % BER it lifts frame survival from 0.30 % to 64.9 %; the remaining
loss is handled by the next frame (telemetry is periodic), not by retransmission. CRC-32 catches what Hamming
mis-corrects before GCM runs.

**Why compress before encrypting?** Ciphertext is incompressible. The fixed 12-byte slot stops length leaking
which frames compressed well (a CRIME-style side channel).

**Why is the IV built from the header?** Uniqueness is guaranteed by `(boot_epoch, seq_nonce)`; the epoch is fsync'd
before the first frame after a reboot (and a corrupt epoch file stops the RTU instead of restarting at 1), so a power
cycle cannot repeat an IV, which would break GCM completely.

**Why two layers of anomaly detection?** The pre-auth guard is cheap and stops volume (floods) before crypto and disk;
the post-auth entropy monitor sees *authenticated* but semantically wrong data (stuck sensor, replay, fuzzing by a
compromised node) that crypto cannot catch.

**Why must the RTU, not the gateway, enforce LOTO and the 20 % SoC floor?** Safety functions sit at the lowest level
(IEC 61511 / IEC 62443 defence in depth): a compromised DMZ or NOC must not be able to start F2 or over-discharge a battery.

**How is exactly-once achieved with a WAL?** At-least-once delivery (ring + WAL replay) plus idempotent upserts on the
natural key `(node_id, boot_epoch, seq_nonce)`; duplicates are absorbed by `ON CONFLICT DO NOTHING` and counted.

**Why `FOR UPDATE` in `reserve_resource`?** Two operators booking the last capacity at the same moment would both read
"enough left" under READ COMMITTED. Locking the node row serialises them; the second sees the first booking and gets EG005.
`run_local_demo.ps1` proves it with two concurrent psql sessions.

**Why PostgreSQL rather than SQL Server Express?** Same features needed (PL/pgSQL functions, JSONB audit, row locks,
`ON CONFLICT`), runs on Windows/Linux/ARM in a small container, and one dialect avoids the schema/JDBC mismatch of v1.x.

**How does the web page work from `file://`?** Every script is a classic script that attaches to `window`
(no ES modules, no fetch of local files); the Digital Twin re-implements the codec and the SIS in JavaScript and is
checked against the same golden vectors.

---

## 8. Security notes and limits

* Lab builds embed **demo keys** (ASCII `EcoGrid-Sentinel-v2-UPLINK-DEMO!` / `...-DNLINK-DEMO!`). Release builds
  (`-DECOGRID_DEV_MODE=OFF`) contain no key bytes; with `ECOGRID_MODE=production` the RTU and the gateway refuse to
  start without `ECOGRID_UPLINK_KEY_HEX` / `ECOGRID_DOWNLINK_KEY_HEX` (64 hex digits), a long API token and a TLS keystore.
* Set `ECOGRID_API_TOKEN` to require an `X-EcoGrid-Token` header on every POST, and `ECOGRID_TLS_KEYSTORE` /
  `ECOGRID_TLS_PASSWORD` (PKCS#12) to serve 8443 over HTTPS. CORS allows only `null` (file://) and localhost origins
  plus `ECOGRID_CORS_ORIGINS`.
* Security levels are **design targets** (SL-3 for OT and DMZ, SL-2 for IT), not an IEC 62443 assessment or
  certification. Known gaps (shared uplink key, shared API token, caller-asserted operator role) are listed in
  [`docs/SECURITY_AND_AUTHORSHIP.md`](docs/SECURITY_AND_AUTHORSHIP.md). Physical interlocks never depend on the role.
* The Cisco IPv6 ACLs are ZBFW class-map matches only; if they were applied as interface `ipv6 traffic-filter`s,
  add `permit icmp any any nd-ns` / `nd-na` before the final deny, or neighbour discovery would stop.
* The RF channel, the 12 RTUs and the dust storm are simulated; the physics is deliberately simple and documented
  in `1_edge-cpp/src/sector_sim.cpp`.

---

## 9. Repository map

```text
EcoGrid_Sentinel/
  README.md  docker-compose.yml  docker-compose.prod.yml  run_local_demo.ps1  run_local_demo.sh
  .github/workflows/  ci.yml (9 jobs)  pages.yml (NOC to GitHub Pages)      .githooks/pre-commit (SSOT drift check)
  docs/         VIVA_GUIDE.md  SECURITY_AND_AUTHORSHIP.md  PRE_EXAM_AUDIT.md  img/noc-overview.png
  tools/        run_all_tests.py  sync_topology.py  verify_acl_matrix.py  acl_netns_probe.py  verify_xpath.py  verify_xsd11.py
                verify_noc_web.py  check_js_types.py  tscheck.cjs  compose_e2e.sh
  shared/       test_vectors.json (15 frame vectors + 3 entropy vectors + FIPS-197 / GCM TC16 / CRC-32 checks)
  1_edge-cpp/   CMakeLists.txt Dockerfile include/{rtu_frame,crypto_huffman,net_socket,plant_bus,modbus_rtu,gpio_line,topology_generated}.hpp src/{sector_sim,test_vectors_cpp}.cpp
  2_coding-infotheory/  codebook_v1.json  entropy_and_fec_lab.py  benchmarks.md
  3_network-cisco/      cisco_ios_acls.cfg  topology_diagram.svg  verification_matrix.md
  4_middleware-java/    pom.xml Dockerfile src/main/java/com/ecogrid/{GatewayMain,SelfTest}.java + api/ codec/ config/ core/ db/ model/ resilience/ security/ util/
  5_database-sql-xml/   01_schema_3nf.sql 02_procs_triggers.sql 03_seed_topology.sql 04_acid_selftest.sql xml/{microgrid_schema.xsd,microgrid_schema_v11.xsd,campus_microgrid.xml,xpath_queries.md}
  6_noc-web/            index.html zones.html reserve.html architecture.html css/style.css js/{codec-twin,chaos-and-modals,app,theme-init,topology.generated}.js
                        types/ecogrid-globals.d.ts tsconfig.json assets/favicon.svg
```
