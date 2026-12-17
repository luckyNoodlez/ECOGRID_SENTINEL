# EcoGrid Sentinel v2.1 - thesis, authorship and security posture

## Thesis

Safety and integrity in a small OT microgrid can be enforced at the edge and proven end to end. Each frame is
authenticated, error-corrected and replay-checked from the RTU to the database, and every physical interlock is
decided by the RTU itself.

One XML source of truth and one set of golden vectors keep four implementations (C++, Java, Python, JavaScript)
byte-identical. Every claim in this repository is tied to an automated test that CI re-runs on each push.

**Scope of proof:**
- **Mechanically proven:** the generated code artifacts (codec, schema, ACLs, partitions, web gates), meaning the automated tests in CI pass. These are tests, not formal verification.
- **Hand-tuned:** the entropy calibration and the physics residual model. That covers the bin widths, the thresholds 0.35 / 1.40-3.20 / 5.00 bits, and the residual predictors. They were tuned on simulated runs and are not derived from field data.

## Authorship & Verification Matrix

The whole codebase was written with an AI assistant (Claude) in this project, and the automated tests prove its behaviour. The last two columns are for the student to fill in honestly:
- **Human-verified:** whether you have read and checked the artifact yourself.
- **Whiteboard-ready:** whether you can derive or explain it without notes.

| Artifact | Authored by | Human-verified | Proving test | Whiteboard-ready (Y/N) |
|---|---|---|---|---|
| `RtuFrame48` layout, 16 B AAD, 96-bit IV (`1_edge-cpp/include/rtu_frame.hpp`) | AI | TODO | `test_vectors_cpp` 15/15 frames; Java/JS/Python golden vectors | TODO |
| AES-256-GCM + CRC-32 (`crypto_huffman.hpp`, `WireCodec.java`, `codec-twin.js`) | AI | TODO | FIPS-197 C.3, GCM TC16, CRC-32 check value; WebCrypto cross-check | TODO |
| Hamming(7,4) + 96 x 7 interleaver | AI | TODO | `entropy_and_fec_lab.py selftest` (300 bursts <= 96 bit); golden vectors with injected errors | TODO |
| Canonical Huffman + sector codebooks (`2_coding-infotheory/codebook_v1.json`) | AI | TODO | golden vectors (compressed decision, codebook id) | TODO |
| Edge SIS: LOTO, SoC floor, thermal, role (`sector_sim.cpp`, `plant_bus.hpp`) | AI | TODO | `sector_sim --self-test`; live suite: F2 LOTO, B1 15 %, B2 40 % | TODO |
| Boot epoch + durable downlink anti-replay (`sector_sim.cpp`, `downlink_guard.hpp`) | AI | TODO | `sector_sim --self-test` (persist, corrupt file refused, replay after reboot) | TODO |
| Pre-auth tiered buckets + 64-slot anti-replay (`PreAuthGuard.java`) | AI | TODO | Java self-test "Stage 1 pre-auth guard" | TODO |
| Miller-Madow multi-channel entropy (`EntropyMonitor.java`) | AI | TODO | Java self-test "Stage 3"; 3 entropy golden vectors; live flood alert | TODO |
| Circuit breaker, 16,384 ring, group-commit WAL (`CircuitBreakerAndWal.java`) | AI | TODO | Java self-test "Stage 4", "WAL group commit"; live blackout + exactly-once | TODO |
| REST/SSE bridge, CORS, TLS, token (`NocHttpBridge.java`) | AI | TODO | Java self-test "NOC HTTP/SSE bridge", "production policy"; `tools/compose_e2e.sh` | TODO |
| 3NF schema, `reserve_resource()` `FOR UPDATE`, audit triggers, partitions (`5_database-sql-xml/`) | AI | TODO | `04_acid_selftest.sql` 20/20; two-session race in `run_local_demo.ps1` | TODO |
| XML manifest, XSD 1.0 + 1.1, XPath (`5_database-sql-xml/xml/`) | AI | TODO | `sync_topology.py --check`; `verify_xsd11.py` 18/18; `verify_xpath.py` 20/20 | TODO |
| Cisco ZBFW + dual-stack ACLs (`3_network-cisco/cisco_ios_acls.cfg`) | AI | TODO | `verify_acl_matrix.py` 28/28; `acl_netns_probe.py` 28/28 + 2/2 negative (CI) | TODO |
| NOC web, Digital Twin, chaos bar, modals (`6_noc-web/`) | AI (from the student's HelioGrid_Web) | TODO | `verify_noc_web.py` 78/78 offline, 79/79 live; `check_js_types.py` | TODO |
| Test runner + CI (`tools/run_all_tests.py`, `.github/workflows/ci.yml`) | AI | TODO | itself: CI green on `main` | TODO |

## STRIDE / IEC 62443 security-level gap table

The zone targets are **design targets**: SL-T 3 for ZONE_OT and ZONE_DMZ, SL-T 2 for ZONE_IT. Nothing here has been assessed or certified against IEC 62443-3-3. The conduits are defined, and tested flow by flow, in the 28-flow matrix [`3_network-cisco/verification_matrix.md`](../3_network-cisco/verification_matrix.md). That matrix is checked by `tools/verify_acl_matrix.py` (a model of the config) and by `tools/acl_netns_probe.py` (real packets, plus 2 negative tests).

FR numbers are IEC 62443-3-3 foundational requirements: FR1 identification and authentication, FR2 use control, FR3 system integrity, FR5 restricted data flow, FR6 timely response to events, FR7 resource availability.

| Zone (target) | STRIDE threat | Control in this repo | Proving test | Gap to the SL target |
|---|---|---|---|---|
| OT (SL-T 3) | **S**poofing: a fake RTU or a forged node_id | AES-256-GCM per frame (AAD = header); per-node bucket charged only after GCM | golden vector V06 (ciphertext tamper -> GCM_AUTH_FAILED); Java "Stage 1-3" | One shared uplink key for all 12 RTUs, so a single cloned RTU can impersonate any node_id. SL 3 wants per-device keys or certificates (FR1). |
| OT | **T**ampering: changed commands or setpoints | Signed downlink, Edge SIS on the RTU, fail-safe plant bus | `sector_sim --self-test`; live LOTO and DoD rejects | No secure boot or firmware signing on the RTU (FR3). |
| OT | **R**epudiation: who sent the command? | Signed RTU ACK carries the verdict; gateway logs; DB `Audit_Logs` | Java "downlink command bus"; `04` T09-T10 (JSONB audit, append-only) | The operator role is asserted by the caller, not bound to a user (see E). No signed per-user audit trail (FR1/FR2). |
| OT | **I**nformation disclosure | GCM confidentiality; fixed 12 B slot (no length leak) | golden vectors; benchmarks | The AES reference code is not constant-time (documented in `crypto_huffman.hpp`). |
| OT | **D**enial of service: jamming, bit errors | Hamming(7,4) + 96 x 7 interleaver; CRC-32 | `entropy_and_fec_lab.py selftest`; live survival 65 % at 1.5 % BER | No physical-layer redundancy (single radio path). |
| OT | **E**levation: start F2 under LOTO, discharge below 20 % | Interlocks decided only on the RTU, independent of role | live suite: F2 -> REJECT_MAINTENANCE_LOTO, B1 15 % -> REJECT_BATTERY_DOD_LIMIT | Covered for physical interlocks. |
| OT -> DMZ conduit | **T**/**S**: replayed or stale frames | 64-slot bitmap per (node_id, boot_epoch); fsync'd, fail-closed boot epoch | Java "Stage 1 pre-auth guard"; `sector_sim` epoch checks | Epoch wraps after 65,535 reboots; keys must be rotated before then. |
| DMZ (SL-T 3) | **D**oS: flood | Tiered pre-auth buckets (endpoint 100/150, IP 1,000/1,500, global 2,000/3,000) before WAL and crypto | Java "Stage 1"; Chaos #3 live (thousands shed, WAL stays empty) | No upstream DDoS scrubbing; a spoofed-source flood relies on uRPF/ACLs (FR7). |
| DMZ | **T**/**D**: database outage, crash | Circuit breaker, 16,384 ring, fsync'd group-commit WAL, idempotent upserts | Java "Stage 4"; live blackout: rows = written = accepted | No WAL replication; WAL disk loss = data loss window. |
| DMZ | **I**nformation disclosure on the NOC API | TLS (PKCS#12) and token in production; CORS allow-list; strict CSP; path-traversal guard | Java "production policy", "HTTP bridge"; `compose_e2e.sh` 401/401/201 | One shared API token, no per-user accounts or MFA (FR1). |
| DMZ | **E**levation: any token holder acts as ADMIN | Physical interlocks do not depend on role | `docs/PRE_EXAM_AUDIT.md` row 9 | **Open gap:** role comes from the request body. SL 3 needs role-based use control bound to an authenticated user (FR2). |
| DMZ -> IT conduit | **S**/**T** on SQL | JDBC to PostgreSQL only (TCP 5432 from the gateway); least-privilege grants; `release_loto()` not granted | ACL T13-T15; `04` T20 (least privilege) | JDBC not TLS-protected in the lab compose. |
| IT (SL-T 2) | **S**poofing: NOC or operator to the gateway | Only TCP 8443 from IT to DMZ; no IT -> OT path | ACL T17-T23 (real packets in CI) | Same shared-token limit as the DMZ. |
| IT | **R**epudiation of reservations | `reserve_resource()` audit rows (JSONB) | `04` T09-T10 | Requester ID is typed into the form, not authenticated. |
| IT | **D**oS: SSE clients | SSE client cap (503 above the limit) | Java "HTTP bridge" | No rate limit on GET endpoints. |
| Management | **E**levation through router SSH | vty ACL: NOC host only, SSH only | ACL T24-T27 | Local accounts on the router; no AAA/TACACS+ in the config. |
| All zones | Detection: semantic attacks that pass crypto | 6-channel residual entropy, 0 false alerts in tuned runs | Java "Stage 3"; live flood -> ANOMALY_FUZZING_SPOOF | Thresholds are hand-tuned on simulated data (FR6 evidence quality). |
