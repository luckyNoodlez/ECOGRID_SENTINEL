#!/usr/bin/env python3
"""
EcoGrid Sentinel v2.1 - Single Source of Truth synchroniser.

1. Validates 5_database-sql-xml/xml/campus_microgrid.xml against microgrid_schema.xsd
   (full XSD 1.0 incl. xs:unique/xs:key/xs:keyref via `xmlschema` or `lxml`).
2. Applies the domain invariants the XSD cannot express (12 nodes, 4 per sector,
   capacities sum to the metadata totals, F2 LOTO, SoC floor = 100 - DoD, IPs inside zone CIDRs).
3. Generates every derived artifact so no layer hand-copies topology:
     1_edge-cpp/include/topology_generated.hpp
     4_middleware-java/src/main/java/com/ecogrid/codec/CodebookV1.java
     4_middleware-java/src/main/java/com/ecogrid/codec/Codebooks.java   (v2.1: all codebooks by id)
     5_database-sql-xml/03_seed_topology.sql
     6_noc-web/js/topology.generated.js       (SSOT + codebook + golden vectors for file://)
     shared/test_vectors.json                 (15 golden frame vectors + entropy + NIST vectors)

Usage:
    python tools/sync_topology.py            # validate + write
    python tools/sync_topology.py --check    # validate + fail if any generated file is stale
"""
from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import os
import random
import sys
import xml.etree.ElementTree as ET
from typing import Dict, List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XML_PATH = os.path.join(ROOT, "5_database-sql-xml", "xml", "campus_microgrid.xml")
XSD_PATH = os.path.join(ROOT, "5_database-sql-xml", "xml", "microgrid_schema.xsd")
XSD11_PATH = os.path.join(os.path.dirname(XSD_PATH), "microgrid_schema_v11.xsd")
NS = {"eg": "urn:ecogrid:sentinel:v2"}

# Fixed, published TEST keys (golden vectors only). Live keys come from ECOGRID_*_KEY_HEX.
TEST_UPLINK_KEY = bytes(range(0x00, 0x20))
TEST_DOWNLINK_KEY = bytes(range(0xA0, 0xC0))


def load_lab():
    path = os.path.join(ROOT, "2_coding-infotheory", "entropy_and_fec_lab.py")
    spec = importlib.util.spec_from_file_location("entropy_and_fec_lab", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lab = load_lab()


# ----------------------------------------------------------------------------
# Validation
# ----------------------------------------------------------------------------
def validate_xsd() -> str:
    try:
        import xmlschema  # type: ignore
        schema = xmlschema.XMLSchema10(XSD_PATH)
        errors = list(schema.iter_errors(XML_PATH))
        if errors:
            raise SystemExit("XSD validation FAILED:\n  " + "\n  ".join(str(e.reason or e) for e in errors[:10]))
        # v2.1: XSD 1.1 co-constraints (xs:assert) layered over the 1.0 schema
        schema11 = xmlschema.XMLSchema11(XSD11_PATH)
        errors = list(schema11.iter_errors(XML_PATH))
        if errors:
            raise SystemExit("XSD 1.1 assertion FAILED:\n  " + "\n  ".join(
                (getattr(e.validator, "path", None) or str(e.reason or e))[:300] for e in errors[:10]))
        n = len(schema11.types["EcoGridTopologyType11"].assertions)
        return "xmlschema %s, XSD 1.0 + XSD 1.1 (%d assertions)" % (xmlschema.__version__, n)
    except ImportError:
        pass
    try:
        from lxml import etree  # type: ignore
        schema = etree.XMLSchema(etree.parse(XSD_PATH))
        doc = etree.parse(XML_PATH)
        if not schema.validate(doc):
            raise SystemExit("XSD validation FAILED:\n  " + "\n  ".join(str(e) for e in schema.error_log[:10]))
        return "lxml"
    except ImportError:
        if os.environ.get("ECOGRID_ALLOW_NO_XSD") == "1":
            return "SKIPPED (ECOGRID_ALLOW_NO_XSD=1; structural checks only)"
        raise SystemExit("No XSD engine found. `pip install xmlschema` (pure Python) or set ECOGRID_ALLOW_NO_XSD=1. "
                         "run_local_demo.ps1 also validates with .NET System.Xml.Schema.")


def parse_topology() -> dict:
    root = ET.parse(XML_PATH).getroot()
    md = root.find("eg:Metadata", NS)
    meta = {child.tag.split("}")[1]: child.text.strip() for child in md}
    zones = []
    for z in root.findall("eg:NetworkZones/eg:Zone", NS):
        zones.append({"id": z.get("id"), "role": z.get("role"), "vlan": int(z.get("vlan")),
                      "ipv4_cidr": z.get("ipv4Cidr"), "ipv6_cidr": z.get("ipv6Cidr"),
                      "iec62443_level": z.get("iec62443Level")})
    nodes = []
    for n in root.findall("eg:Nodes/eg:Node", NS):
        sl = n.find("eg:SafetyLimits", NS)

        def opt(name):
            v = sl.get(name)
            return float(v) if v is not None else None
        nodes.append({
            "id": int(n.get("numericId")), "code": n.get("code"), "sector": n.get("sector"),
            "state": n.get("state"), "zone": n.get("zoneRef"), "ipv4": n.get("ipAddress"),
            "ipv6": n.get("ipv6Address"), "display_name": n.find("eg:DisplayName", NS).text.strip(),
            "capacity": float(n.find("eg:CapacityValue", NS).text), "unit": n.find("eg:CapacityUnit", NS).text.strip(),
            "max_temp_c": float(sl.get("maxTempC")), "min_soc_pct": opt("minSoCPercent"),
            "max_dod_pct": opt("maxDoDPercent"), "max_pm25_ugm3": opt("maxPm25UgM3"),
            "max_tds_ppm": opt("maxTdsPpm"),
            "edge_interlock_locked": sl.get("edgeInterlockLocked") in ("true", "1"),
        })
    nodes.sort(key=lambda x: x["id"])
    return {"metadata": meta, "zones": zones, "nodes": nodes}


def check_invariants(topo: dict) -> List[str]:
    errs = []
    nodes, meta = topo["nodes"], topo["metadata"]
    if [n["id"] for n in nodes] != list(range(12)):
        errs.append("node ids must be exactly 0..11")
    expect = {"SOLAR_BANK": ("S", range(0, 4), "kWp"), "BATTERY_VAULT": ("B", range(4, 8), "kWh"),
              "FILTRATION_BAY": ("F", range(8, 12), "kW_load")}
    for n in nodes:
        prefix, ids, unit = expect[n["sector"]]
        if not n["code"].startswith(prefix) or n["id"] not in ids or n["unit"] != unit:
            errs.append("{}: sector/code/id/unit mismatch".format(n["code"]))
        if n["sector"] == "BATTERY_VAULT":
            if n["min_soc_pct"] is None or n["max_dod_pct"] is None:
                errs.append("{}: battery needs minSoCPercent and maxDoDPercent".format(n["code"]))
            elif abs(n["min_soc_pct"] + n["max_dod_pct"] - 100.0) > 1e-9:
                errs.append("{}: minSoC + maxDoD must equal 100".format(n["code"]))
            elif abs(n["min_soc_pct"] - float(meta["MinBatterySoCPercent"])) > 1e-9:
                errs.append("{}: minSoC differs from metadata".format(n["code"]))
        if n["sector"] == "FILTRATION_BAY" and (n["max_pm25_ugm3"] is None or n["max_tds_ppm"] is None):
            errs.append("{}: filtration needs PM2.5 and TDS limits".format(n["code"]))
        if n["edge_interlock_locked"] != (n["state"] == "MAINTENANCE"):
            errs.append("{}: edgeInterlockLocked must be true exactly when state=MAINTENANCE (LOTO)".format(n["code"]))
    solar = sum(n["capacity"] for n in nodes if n["sector"] == "SOLAR_BANK")
    batt = sum(n["capacity"] for n in nodes if n["sector"] == "BATTERY_VAULT")
    if abs(solar - float(meta["TotalSolarKwp"])) > 1e-6:
        errs.append("solar capacity {} != TotalSolarKwp {}".format(solar, meta["TotalSolarKwp"]))
    if abs(batt - float(meta["TotalBatteryKwh"])) > 1e-6:
        errs.append("battery capacity {} != TotalBatteryKwh {}".format(batt, meta["TotalBatteryKwh"]))
    f2 = nodes[9]
    if not (f2["code"] == "F2" and f2["state"] == "MAINTENANCE" and f2["edge_interlock_locked"]):
        errs.append("F2 (node 9) must be MAINTENANCE with edgeInterlockLocked=true")
    zones = {z["id"]: z for z in topo["zones"]}
    for n in nodes:
        z = zones[n["zone"]]
        if ipaddress.ip_address(n["ipv4"]) not in ipaddress.ip_network(z["ipv4_cidr"]):
            errs.append("{}: {} outside {}".format(n["code"], n["ipv4"], z["ipv4_cidr"]))
        if ipaddress.ip_address(n["ipv6"]) not in ipaddress.ip_network(z["ipv6_cidr"]):
            errs.append("{}: {} outside {}".format(n["code"], n["ipv6"], z["ipv6_cidr"]))
    return errs


# ----------------------------------------------------------------------------
# Golden vectors
# ----------------------------------------------------------------------------
TS = 1797379200   # 2026-12-16T00:00:00Z


SECTOR_OF = {}   # node_id -> sector, filled by build_vectors


def telemetry_vector(vid, name, desc, node_id, epoch, seq, fields, reference, flags, codecs, channel, rx_builder=None):
    payload, compressed, cb = lab.choose_payload_v21(codecs, lab.PROFILE_FOR_SECTOR[SECTOR_OF[node_id]], fields, seq, reference)
    f = flags | (lab.FLAG_COMPRESSED if compressed else 0)
    frame = lab.seal_frame(TEST_UPLINK_KEY, node_id, 1, epoch, seq, TS + seq, payload, f, codebook_id=cb)
    wire = lab.fec_encode_48_to_84(frame)
    rx = rx_builder(frame, wire) if rx_builder else wire
    return {
        "id": vid, "name": name, "description": desc,
        "input": {"kind": "telemetry", "node_id": node_id, "key_id": 1, "boot_epoch": epoch, "seq_nonce": seq,
                  "unix_ts": TS + seq, "flags": flags, "fields": fields, "reference_fields": reference},
        "encode_check": True,
        "expected_encode": {"compressed": compressed, "codebook_id": cb, "payload_len": len(payload),
                            "payload_hex": payload.hex(), "frame48_hex": frame.hex(), "wire84_hex": wire.hex()},
        "channel": channel, "rx_wire84_hex": rx.hex(),
    }


def command_vector(vid, name, desc, topo, target, opcode, arg_x10, role, epoch, seq, temp_c):
    payload = bytes([opcode, target, (arg_x10 >> 8) & 0xFF, arg_x10 & 0xFF, role])
    frame = lab.seal_frame(TEST_DOWNLINK_KEY, target, 2, epoch, seq, TS + seq, payload, lab.FLAG_CMD_FRAME)
    wire = lab.fec_encode_48_to_84(frame)
    verdict = lab.evaluate_edge_sis(topo["nodes"][target], opcode, arg_x10, role, temp_c)
    return {
        "id": vid, "name": name, "description": desc,
        "input": {"kind": "command", "node_id": target, "key_id": 2, "boot_epoch": epoch, "seq_nonce": seq,
                  "unix_ts": TS + seq, "flags": lab.FLAG_CMD_FRAME,
                  "command": {"opcode": opcode, "target_node": target, "arg_x10": arg_x10, "operator_role": role}},
        "encode_check": True,
        "expected_encode": {"compressed": False, "codebook_id": 0, "payload_len": len(payload),
                            "payload_hex": payload.hex(), "frame48_hex": frame.hex(), "wire84_hex": wire.hex()},
        "channel": {"type": "clean"}, "rx_wire84_hex": wire.hex(),
        "sis": {"current_temp_c": temp_c, "expected_verdict": lab.SIS_NAMES[verdict], "expected_code": verdict},
    }


def expected_decode(vec, codecs):
    keys = {1: TEST_UPLINK_KEY, 2: TEST_DOWNLINK_KEY}
    try:
        res = lab.open_wire(keys, bytes.fromhex(vec["rx_wire84_hex"]))
    except lab.FrameError as e:
        _, repairs = lab.fec_decode_84_to_48(bytes.fromhex(vec["rx_wire84_hex"]))
        return {"status": e.code, "corrected_bits": repairs}
    out = {"status": "OK", "corrected_bits": res["repairs"], "flags": res["flags"], "node_id": res["node_id"],
           "boot_epoch": res["boot_epoch"], "seq_nonce": res["seq"], "key_id": res["key_id"],
           "minor": res["minor"], "codebook_id": res["codebook_id"], "payload_hex": res["payload"].hex()}
    if res["diag"] is not None:
        idx, cnt, did, data = res["diag"]
        out["diag"] = {"index": idx, "count": cnt, "diag_id": did, "data_hex": data.hex()}
    elif vec["input"]["kind"] == "telemetry":
        if res["flags"] & lab.FLAG_COMPRESSED:
            deltas = codecs[res["codebook_id"]].decode_deltas(res["payload"], lab.NUM_FIELDS)
            out["fields"] = [lab.to_int16(r + d) for r, d in zip(vec["input"]["reference_fields"], deltas)]
        else:
            out["fields"] = lab.decode_raw_fields(res["payload"])
        assert out["fields"] == vec["input"]["fields"], vec["id"]
    return out


def build_vectors(topo: dict, lengths: List[int], books: List[List[int]]) -> dict:
    codec = [lab.HuffmanCodec(b) for b in books]
    for n in topo["nodes"]:
        SECTOR_OF[n["id"]] = n["sector"]
    v = []
    v.append(telemetry_vector(
        "V01", "solar_keyframe_raw", "S1 key frame (seq % 8 == 0) is always raw: 5 x int16 big-endian = 10 B.",
        0, 3, 1024, [6121, 1622, 562, 846, 0], None, 0, codec, {"type": "clean"}))
    v.append(telemetry_vector(
        "V02", "solar_delta_huffman", "S1 delta frame vs key frame 1024: deltas [-2,+3,-2,+5,0] Huffman-coded.",
        0, 3, 1027, [6119, 1625, 560, 851, 0], [6121, 1622, 562, 846, 0], 0, codec, {"type": "clean"}))
    v.append(telemetry_vector(
        "V03", "battery_critical_soc_floor", "B2 reports SoC 19.4 % (< 20 % floor): CRITICAL flag set, delta coded.",
        5, 3, 77, [7334, -762, 334, 194, 0], [7336, -760, 333, 195, 0], lab.FLAG_CRITICAL, codec, {"type": "clean"}))
    single_flips = [lab.codeword_bit(cw, (cw * 3) % 7) for cw in (0, 11, 23, 37, 48, 59, 70, 82, 95)]
    v.append(telemetry_vector(
        "V04", "filtration_hamming_repair", "F3 dust-storm key frame; 9 single-bit errors in 9 codewords are all repaired.",
        10, 3, 4096, [4002, 1617, 386, 2181, 152], None, lab.FLAG_CRITICAL, codec,
        {"type": "bit_flips", "bits": single_flips}, lambda fr, w: lab.flip_bits(w, single_flips)))
    double = [lab.codeword_bit(5, 1), lab.codeword_bit(5, 4)]
    v.append(telemetry_vector(
        "V05", "burst_uncorrectable_crc", "Same F3 frame with 2 flips inside codeword 5: Hamming mis-corrects, CRC-32 rejects.",
        10, 3, 4096, [4002, 1617, 386, 2181, 152], None, lab.FLAG_CRITICAL, codec,
        {"type": "bit_flips", "bits": double}, lambda fr, w: lab.flip_bits(w, double)))

    def tamper(frame, _wire):
        t = bytearray(frame)
        t[20] ^= 0x01
        t[44:48] = lab.crc32_ieee(bytes(t[:44])).to_bytes(4, "big")
        return lab.fec_encode_48_to_84(bytes(t))
    v.append(telemetry_vector(
        "V06", "mitm_ciphertext_tamper", "S4 frame with one ciphertext bit flipped and CRC recomputed (MITM): GCM tag rejects.",
        3, 3, 512, [6098, 1590, 571, 832, 0], None, 0, codec,
        {"type": "tamper", "frame_byte": 20, "xor": 1, "recompute_crc": True}, tamper))
    v.append(command_vector(
        "V07", "downlink_soc_below_floor", "Downlink SET_TARGET_SOC B1 -> 15.0 %: authentic, but Edge SIS rejects (80 % DoD).",
        topo, 4, lab.OP_SET_TARGET_SOC, 150, 2, 1, 40, 31.0))
    v.append(command_vector(
        "V08", "downlink_f2_loto", "Downlink SET_STATE F2 -> ACTIVE by ADMIN: Edge SIS rejects (LOTO maintenance lock).",
        topo, 9, lab.OP_SET_STATE, 0, 3, 1, 41, 30.0))
    v.append(telemetry_vector(
        "V09", "escape_heavy_raw_fallback", "S2 delta frame with 4 large jumps: Huffman needs 86 bits (11 B >= 10 B raw), raw fallback.",
        1, 3, 2049, [6810, 2500, 150, 1120, 0], [6110, 1600, 550, 820, 0], 0, codec, {"type": "clean"}))

    forged_payload = lab.encode_raw_fields([6000, 1500, 500, 800, 0])
    forged = lab.seal_frame(TEST_UPLINK_KEY, 12, 1, 3, 9, TS + 9, forged_payload, 0)
    fw = lab.fec_encode_48_to_84(forged)
    v.append({
        "id": "V10", "name": "forged_node_id_header", "description":
        "Attacker-built frame claiming node_id 12 (valid CRC): rejected on header checks before AES runs.",
        "input": {"kind": "telemetry", "node_id": 12, "key_id": 1, "boot_epoch": 3, "seq_nonce": 9,
                  "unix_ts": TS + 9, "flags": 0, "fields": [6000, 1500, 500, 800, 0], "reference_fields": None},
        "encode_check": False,
        "expected_encode": {"compressed": False, "codebook_id": 0, "payload_len": 10, "payload_hex": forged_payload.hex(),
                            "frame48_hex": forged.hex(), "wire84_hex": fw.hex()},
        "channel": {"type": "forged_header"}, "rx_wire84_hex": fw.hex(),
    })
    # ---- v2.1 vectors
    burst = list(range(300, 340))            # 40 adjacent wire bits: each lands in a different codeword
    v.append(telemetry_vector(
        "V11", "rf_burst_interleaved", "F1 key frame hit by a 40-bit RF burst: the 96x7 interleaver spreads it to 40 codewords, all repaired.",
        8, 3, 2048, [4001, 1125, 349, 241, 151], None, 0, codec,
        {"type": "bit_flips", "bits": burst}, lambda fr, w: lab.flip_bits(w, burst)))
    batt_ref = [7408, 568, 302, 812, 0]
    batt = None
    for dv, di, dt, ds in ((0, 0, 0, 1), (0, 1, 0, 1), (1, 0, 0, 1), (0, 0, 1, 1), (-1, 1, 0, 1), (1, 1, 0, 1), (0, 1, 1, 1), (2, 1, 0, 1)):
        cand = [batt_ref[0] + dv, batt_ref[1] + di, batt_ref[2] + dt, batt_ref[3] + ds, 0]
        _p, comp, cb = lab.choose_payload_v21(codec, 2, cand, 4099, batt_ref)
        if comp and cb == 2:
            batt = cand
            break
    assert batt is not None, "no battery delta frame where the trained profile codebook wins"
    v.append(telemetry_vector(
        "V12", "battery_profile_codebook", "B3 delta frame coded with the trained BATTERY_VAULT codebook (id 2 in key_id[7:4]).",
        6, 3, 4099, batt, batt_ref, 0, codec, {"type": "clean"}))
    diag_msg = b"B3 SIS: SoC floor 20% hold"
    diag_pl = lab.diag_payloads(0x2A, diag_msg)[0]
    dframe = lab.seal_frame(TEST_UPLINK_KEY, 6, 1, 3, 4100, TS + 4100, diag_pl, 0)
    dwire = lab.fec_encode_48_to_84(dframe)
    v.append({
        "id": "V13", "name": "diagnostic_fragment", "description":
        "Fragment 0 of a 3-fragment RTU diagnostic message (marker 0xDF, 9 data bytes per fragment, minor version 2).",
        "input": {"kind": "diagnostic", "node_id": 6, "key_id": 1, "boot_epoch": 3, "seq_nonce": 4100,
                  "unix_ts": TS + 4100, "flags": 0, "diag_id": 0x2A, "message_hex": diag_msg.hex()},
        "encode_check": True,
        "expected_encode": {"compressed": False, "codebook_id": 0, "payload_len": 12, "payload_hex": diag_pl.hex(),
                            "frame48_hex": dframe.hex(), "wire84_hex": dwire.hex()},
        "channel": {"type": "clean"}, "rx_wire84_hex": dwire.hex(),
    })
    bad_cb = lab.seal_frame(TEST_UPLINK_KEY, 1, 1, 3, 2051, TS + 2051, bytes.fromhex("5a5a5a"), lab.FLAG_COMPRESSED, codebook_id=9)
    bw = lab.fec_encode_48_to_84(bad_cb)
    v.append({
        "id": "V14", "name": "unknown_codebook_rejected", "description":
        "Authentic-looking compressed frame naming codebook 9 (only 0..3 exist): rejected on header checks.",
        "input": {"kind": "telemetry", "node_id": 1, "key_id": 1, "boot_epoch": 3, "seq_nonce": 2051,
                  "unix_ts": TS + 2051, "flags": lab.FLAG_COMPRESSED, "fields": None, "reference_fields": None},
        "encode_check": False,
        "expected_encode": {"compressed": True, "codebook_id": 9, "payload_len": 3, "payload_hex": "5a5a5a",
                            "frame48_hex": bad_cb.hex(), "wire84_hex": bw.hex()},
        "channel": {"type": "forged_header"}, "rx_wire84_hex": bw.hex(),
    })
    legacy_payload = lab.encode_raw_fields([6125, 1630, 561, 848, 0])
    legacy = lab.seal_frame(TEST_UPLINK_KEY, 0, 1, 3, 1032, TS + 1032, legacy_payload, 0, minor=lab.CODEC_VER_1)
    lw = lab.fec_encode_48_to_84(legacy)
    v.append({
        "id": "V15", "name": "minor_version_1_accepted", "description":
        "Raw S1 frame whose header says protocol minor 1 (v2.0 semantics): still accepted by v2.1 receivers.",
        "input": {"kind": "telemetry", "node_id": 0, "key_id": 1, "boot_epoch": 3, "seq_nonce": 1032,
                  "unix_ts": TS + 1032, "flags": 0, "fields": [6125, 1630, 561, 848, 0], "reference_fields": None,
                  "minor": 1},
        "encode_check": True,
        "expected_encode": {"compressed": False, "codebook_id": 0, "payload_len": 10, "payload_hex": legacy_payload.hex(),
                            "frame48_hex": legacy.hex(), "wire84_hex": lw.hex()},
        "channel": {"type": "clean"}, "rx_wire84_hex": lw.hex(),
    })
    for vec in v:
        vec["expected_decode"] = expected_decode(vec, codec)

    expect_status = ["OK", "OK", "OK", "OK", "CRC32_MISMATCH", "GCM_AUTH_FAILED", "OK", "OK", "OK", "INVALID_HEADER_FIELDS",
                     "OK", "OK", "OK", "INVALID_HEADER_FIELDS", "OK"]
    for vec, st in zip(v, expect_status):
        assert vec["expected_decode"]["status"] == st, (vec["id"], vec["expected_decode"])
    assert v[1]["expected_encode"]["compressed"] and not v[8]["expected_encode"]["compressed"]
    assert v[3]["expected_decode"]["corrected_bits"] == 9
    assert v[6]["sis"]["expected_verdict"] == "REJECT_BATTERY_DOD_LIMIT"
    assert v[7]["sis"]["expected_verdict"] == "REJECT_MAINTENANCE_LOTO"
    assert v[10]["expected_decode"]["corrected_bits"] == 40
    assert v[11]["expected_decode"]["codebook_id"] == 2 and v[11]["expected_encode"]["compressed"]
    assert v[12]["expected_decode"]["diag"]["count"] == 3 and v[14]["expected_decode"]["minor"] == 1

    rng = random.Random(62443)
    ent = []
    for name, gen, cls in (
            ("stuck_sensor", lambda: 32, "ANOMALY_STUCK_REPLAY"),
            ("normal_noise", lambda: lab.entropy_symbol(int(round(rng.gauss(0, 1.7)))), "NORMAL"),
            ("fuzzing_uniform", lambda: rng.randrange(64), "ANOMALY_FUZZING_SPOOF")):
        syms = [gen() for _ in range(lab.ENTROPY_WINDOW)]
        h, hmm, k = lab.miller_madow(syms)
        assert lab.classify_entropy(hmm, len(syms)) == cls
        ent.append({"name": name, "symbols": syms, "expected_h_plugin": round(h, 6), "expected_k_hat": k,
                    "expected_h_mm": round(hmm, 6), "expected_class": cls})

    return {
        "schema": "ecogrid-test-vectors/v2",
        "codec_version": "codec_v2.1",
        "generated_by": "tools/sync_topology.py (reference codec: 2_coding-infotheory/entropy_and_fec_lab.py)",
        "keys": {"uplink_key_id": 1, "uplink_hex": TEST_UPLINK_KEY.hex(),
                 "downlink_key_id": 2, "downlink_hex": TEST_DOWNLINK_KEY.hex(),
                 "note": "TEST KEYS ONLY. Never deploy these values."},
        "codebook_bit_lengths": lengths,
        "codebooks": books,
        "constants": {"frame_bytes": 48, "wire_bytes": 84, "magic": "4847", "keyframe_interval": 8,
                      "raw_payload_bytes": 10, "cipher_slot_bytes": 12, "proto_minor": lab.PROTO_MINOR_V21,
                      "supported_minors": list(lab.SUPPORTED_MINORS), "interleave_depth": lab.INTERLEAVE_DEPTH,
                      "diag_marker": lab.DIAG_MARKER, "num_codebooks": len(books),
                      "profile_codebook": dict(lab.PROFILE_FOR_SECTOR),
                      "flags": {"COMPRESSED": 16, "CRITICAL": 32, "CMD_FRAME": 64, "INTERLOCK_VIOLATION": 128}},
        "nist": {
            "aes256_fips197": {"key_hex": bytes(range(32)).hex(), "plaintext_hex": "00112233445566778899aabbccddeeff",
                               "ciphertext_hex": "8ea2b7ca516745bfeafc49904b496089"},
            "gcm_tc16": {"key_hex": "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                         "iv_hex": "cafebabefacedbaddecaf888",
                         "aad_hex": "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                         "plaintext_hex": "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                                          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                         "ciphertext_hex": "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                                           "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                         "tag_hex": "76fc6ece0f4e1768cddf8853bb2d551b"},
            "crc32_check": {"ascii": "123456789", "crc_hex": "cbf43926"},
        },
        "frame_vectors": v,
        "entropy_vectors": ent,
    }


# ----------------------------------------------------------------------------
# Emitters
# ----------------------------------------------------------------------------
HEADER_NOTE = "GENERATED by tools/sync_topology.py from 5_database-sql-xml/xml/campus_microgrid.xml - DO NOT EDIT."


def cnum(x):
    return "0.0" if x is None else repr(float(x))


def emit_cpp(topo: dict, lengths: List[int], books: List[List[int]]) -> str:
    rows = []
    for n in topo["nodes"]:
        rows.append('    NodeSpec{{{id}, "{code}", Sector::{sector}, "{name}", {cap}, "{unit}", {mt}, {soc}, {dod}, {pm}, {tds}, {lock}, {maint}, "{v4}", "{v6}"}},'.format(
            id=n["id"], code=n["code"], sector=n["sector"], name=n["display_name"].replace('"', '\\"'),
            cap=cnum(n["capacity"]), unit=n["unit"], mt=cnum(n["max_temp_c"]), soc=cnum(n["min_soc_pct"]),
            dod=cnum(n["max_dod_pct"]), pm=cnum(n["max_pm25_ugm3"]), tds=cnum(n["max_tds_ppm"]),
            lock="true" if n["edge_interlock_locked"] else "false",
            maint="true" if n["state"] == "MAINTENANCE" else "false", v4=n["ipv4"], v6=n["ipv6"]))
    meta = topo["metadata"]
    return "\n".join([
        "// " + HEADER_NOTE,
        "#pragma once",
        "#include <array>",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace ecogrid::topology {",
        "",
        "enum class Sector : uint8_t { SOLAR_BANK = 0, BATTERY_VAULT = 1, FILTRATION_BAY = 2 };",
        "",
        "struct NodeSpec {",
        "    uint8_t     id;",
        "    const char* code;",
        "    Sector      sector;",
        "    const char* display_name;",
        "    double      capacity;",
        "    const char* unit;",
        "    double      max_temp_c;",
        "    double      min_soc_pct;     // 0 when not a battery",
        "    double      max_dod_pct;",
        "    double      max_pm25_ugm3;",
        "    double      max_tds_ppm;",
        "    bool        edge_interlock_locked;",
        "    bool        maintenance;",
        "    const char* ipv4;",
        "    const char* ipv6;",
        "};",
        "",
        "inline constexpr const char* kSystemName = \"{}\";".format(meta["SystemName"]),
        "inline constexpr double kTotalSolarKwp = {};".format(cnum(meta["TotalSolarKwp"])),
        "inline constexpr double kTotalBatteryKwh = {};".format(cnum(meta["TotalBatteryKwh"])),
        "inline constexpr double kMinBatterySoCPercent = {};".format(cnum(meta["MinBatterySoCPercent"])),
        "",
        "inline constexpr std::array<NodeSpec, 12> kNodes = {{",
        *rows,
        "}};",
        "",
        "// codec_v1 canonical Huffman bit lengths, symbols 0..30 = delta -15..+15, 31 = ESC",
        "inline constexpr std::array<uint8_t, 32> kHuffmanBitLengths = {{" + ", ".join(map(str, lengths)) + "}};",
        "",
        "// v2.1 codebooks by id (frame key_id[7:4]): 0 = codec_v1, 1 = solar_bank, 2 = battery_vault, 3 = filtration_bay",
        "inline constexpr std::size_t kNumCodebooks = {};".format(len(books)),
        "inline constexpr std::array<std::array<uint8_t, 32>, {}> kCodebookBitLengths = {{{{".format(len(books)),
        *["    {{" + ", ".join(map(str, b)) + "}}," for b in books],
        "}};",
        "// profile codebook per Sector (SOLAR_BANK, BATTERY_VAULT, FILTRATION_BAY)",
        "inline constexpr std::array<uint8_t, 3> kProfileCodebook = {{" + ", ".join(
            str(lab.PROFILE_FOR_SECTOR[s]) for s in ("SOLAR_BANK", "BATTERY_VAULT", "FILTRATION_BAY")) + "}};",
        "",
        "} // namespace ecogrid::topology",
        "",
    ])


def emit_java(lengths: List[int]) -> str:
    return "\n".join([
        "// " + HEADER_NOTE,
        "package com.ecogrid.codec;",
        "",
        "/** codec_v1 canonical Huffman bit lengths (symbols 0..30 = delta -15..+15, 31 = ESC + 16-bit delta). */",
        "public final class CodebookV1 {",
        "    private CodebookV1() { }",
        "",
        "    public static final String VERSION = \"codec_v1\";",
        "    public static final int KEYFRAME_INTERVAL = 8;",
        "    public static final int[] BIT_LENGTHS = {" + ", ".join(map(str, lengths)) + "};",
        "}",
        "",
    ])


def sql_str(s):
    return "'" + str(s).replace("'", "''") + "'"


def sql_num(x):
    return "NULL" if x is None else "{:.2f}".format(x)


def emit_java_books(books: List[List[int]]) -> str:
    return "\n".join([
        "// " + HEADER_NOTE,
        "package com.ecogrid.codec;",
        "",
        "/** v2.1 canonical Huffman codebooks by id (frame key_id[7:4]): 0 = codec_v1, 1..3 = trained sector profiles. */",
        "public final class Codebooks {",
        "    private Codebooks() { }",
        "",
        "    public static final int COUNT = {};".format(len(books)),
        "    /** profile codebook per sector: SOLAR_BANK, BATTERY_VAULT, FILTRATION_BAY. */",
        "    public static final int[] PROFILE = {" + ", ".join(
            str(lab.PROFILE_FOR_SECTOR[s]) for s in ("SOLAR_BANK", "BATTERY_VAULT", "FILTRATION_BAY")) + "};",
        "    public static final int[][] BIT_LENGTHS = {",
        *["        {" + ", ".join(map(str, b)) + "}," for b in books],
        "    };",
        "}",
        "",
    ])


def emit_sql(topo: dict) -> str:
    meta = topo["metadata"]
    out = ["-- " + HEADER_NOTE,
           "-- EcoGrid Sentinel v2.0 - canonical 12-node seed (PostgreSQL 16). Idempotent: safe to re-run.",
           "BEGIN;",
           "",
           "INSERT INTO microgrid_metadata (singleton, system_name, protocol_version, codec_version, total_solar_kwp,",
           "                                total_battery_kwh, max_battery_dod_pct, min_battery_soc_pct, ambient_max_temp_c)",
           "VALUES (TRUE, {}, {}, {}, {}, {}, {}, {}, {})".format(
               sql_str(meta["SystemName"]), sql_str(meta["ProtocolVersion"]), sql_str(meta["CodecVersion"]),
               meta["TotalSolarKwp"], meta["TotalBatteryKwh"], meta["MaxBatteryDoDPercent"],
               meta["MinBatterySoCPercent"], meta["AmbientMaxTempC"]),
           "ON CONFLICT (singleton) DO UPDATE SET system_name = EXCLUDED.system_name, protocol_version = EXCLUDED.protocol_version,",
           "    codec_version = EXCLUDED.codec_version, total_solar_kwp = EXCLUDED.total_solar_kwp,",
           "    total_battery_kwh = EXCLUDED.total_battery_kwh, max_battery_dod_pct = EXCLUDED.max_battery_dod_pct,",
           "    min_battery_soc_pct = EXCLUDED.min_battery_soc_pct, ambient_max_temp_c = EXCLUDED.ambient_max_temp_c;",
           "",
           "INSERT INTO zones (zone_id, role_name, vlan_id, ipv4_cidr, ipv6_cidr, iec62443_level) VALUES"]
    zrows = ["    ({}, {}, {}, {}::cidr, {}::cidr, {})".format(
        sql_str(z["id"]), sql_str(z["role"]), z["vlan"], sql_str(z["ipv4_cidr"]), sql_str(z["ipv6_cidr"]),
        sql_str(z["iec62443_level"])) for z in topo["zones"]]
    out.append(",\n".join(zrows))
    out += ["ON CONFLICT (zone_id) DO UPDATE SET role_name = EXCLUDED.role_name, vlan_id = EXCLUDED.vlan_id,",
            "    ipv4_cidr = EXCLUDED.ipv4_cidr, ipv6_cidr = EXCLUDED.ipv6_cidr, iec62443_level = EXCLUDED.iec62443_level;",
            "",
            "INSERT INTO nodes (node_id, node_code, zone_id, sector, display_name, operational_state, ipv4_address,",
            "                   ipv6_address, capacity_value, capacity_unit) VALUES"]
    nrows = ["    ({}, {}, {}, {}, {}, {}, {}::inet, {}::inet, {:.2f}, {})".format(
        n["id"], sql_str(n["code"]), sql_str(n["zone"]), sql_str(n["sector"]), sql_str(n["display_name"]),
        sql_str(n["state"]), sql_str(n["ipv4"]), sql_str(n["ipv6"]), n["capacity"], sql_str(n["unit"]))
        for n in topo["nodes"]]
    out.append(",\n".join(nrows))
    out += ["ON CONFLICT (node_id) DO UPDATE SET node_code = EXCLUDED.node_code, zone_id = EXCLUDED.zone_id,",
            "    sector = EXCLUDED.sector, display_name = EXCLUDED.display_name, operational_state = EXCLUDED.operational_state,",
            "    ipv4_address = EXCLUDED.ipv4_address, ipv6_address = EXCLUDED.ipv6_address,",
            "    capacity_value = EXCLUDED.capacity_value, capacity_unit = EXCLUDED.capacity_unit;",
            "",
            "INSERT INTO safety_limits (node_id, max_temp_c, min_soc_pct, max_dod_pct, max_pm25_ugm3, max_tds_ppm,",
            "                           edge_interlock_locked) VALUES"]
    srows = ["    ({}, {:.2f}, {}, {}, {}, {}, {})".format(
        n["id"], n["max_temp_c"], sql_num(n["min_soc_pct"]), sql_num(n["max_dod_pct"]), sql_num(n["max_pm25_ugm3"]),
        sql_num(n["max_tds_ppm"]), "TRUE" if n["edge_interlock_locked"] else "FALSE") for n in topo["nodes"]]
    out.append(",\n".join(srows))
    out += ["ON CONFLICT (node_id) DO UPDATE SET max_temp_c = EXCLUDED.max_temp_c, min_soc_pct = EXCLUDED.min_soc_pct,",
            "    max_dod_pct = EXCLUDED.max_dod_pct, max_pm25_ugm3 = EXCLUDED.max_pm25_ugm3,",
            "    max_tds_ppm = EXCLUDED.max_tds_ppm, edge_interlock_locked = EXCLUDED.edge_interlock_locked;",
            "",
            "COMMIT;",
            ""]
    return "\n".join(out)


def emit_js(topo: dict, lengths: List[int], books: List[List[int]], vectors: dict) -> str:
    js_topo = {
        "metadata": topo["metadata"],
        "zones": topo["zones"],
        "nodes": [{
            "id": n["id"], "code": n["code"], "sector": n["sector"], "state": n["state"], "zone": n["zone"],
            "ipv4": n["ipv4"], "ipv6": n["ipv6"], "name": n["display_name"], "capacity": n["capacity"],
            "unit": n["unit"], "maxTempC": n["max_temp_c"], "minSocPct": n["min_soc_pct"],
            "maxDodPct": n["max_dod_pct"], "maxPm25": n["max_pm25_ugm3"], "maxTdsPpm": n["max_tds_ppm"],
            "locked": n["edge_interlock_locked"]} for n in topo["nodes"]],
    }
    return "\n".join([
        "/* " + HEADER_NOTE + " */",
        "/* Classic script (no ES module syntax) so every page also works when opened from file://. */",
        "(function (global) {",
        "  \"use strict\";",
        "  global.ECOGRID_TOPOLOGY = " + json.dumps(js_topo, separators=(",", ":")) + ";",
        "  global.ECOGRID_CODEBOOK = {version: \"codec_v1\", keyframeInterval: 8, bitLengths: " + json.dumps(lengths)
        + ", books: " + json.dumps(books) + ", profile: " + json.dumps(lab.PROFILE_FOR_SECTOR, separators=(",", ":")) + "};",
        "  global.ECOGRID_TEST_VECTORS = " + json.dumps(vectors, separators=(",", ":")) + ";",
        "})(window);",
        "",
    ])


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate the SSOT XML and regenerate all derived artifacts.")
    ap.add_argument("--check", action="store_true", help="fail if any generated file differs from disk")
    args = ap.parse_args()

    engine = validate_xsd()
    topo = parse_topology()
    errs = check_invariants(topo)
    if errs:
        print("SSOT invariant check FAILED:\n  " + "\n  ".join(errs))
        return 1
    lab.nist_self_test()
    lengths = lab.load_codebook()
    books = lab.load_codebooks()
    vectors = build_vectors(topo, lengths, books)

    outputs: Dict[str, str] = {
        os.path.join(ROOT, "1_edge-cpp", "include", "topology_generated.hpp"): emit_cpp(topo, lengths, books),
        os.path.join(ROOT, "4_middleware-java", "src", "main", "java", "com", "ecogrid", "codec", "CodebookV1.java"): emit_java(lengths),
        os.path.join(ROOT, "4_middleware-java", "src", "main", "java", "com", "ecogrid", "codec", "Codebooks.java"): emit_java_books(books),
        os.path.join(ROOT, "5_database-sql-xml", "03_seed_topology.sql"): emit_sql(topo),
        os.path.join(ROOT, "6_noc-web", "js", "topology.generated.js"): emit_js(topo, lengths, books, vectors),
        os.path.join(ROOT, "shared", "test_vectors.json"): json.dumps(vectors, indent=2) + "\n",
    }
    stale = []
    for path, content in outputs.items():
        rel = os.path.relpath(path, ROOT)
        old = None
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                old = fh.read()
        if args.check:
            if old != content:
                stale.append(rel)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        print("  wrote {:<70} {:>7} B{}".format(rel, len(content.encode()), "" if old != content else " (unchanged)"))
    print("XSD validation: PASS ({})".format(engine))
    print("SSOT invariants: PASS (12 nodes, 540.0 kWp, 1000.0 kWh, F2 LOTO, SoC floor 20 %, IPs in zone CIDRs)")
    print("Golden vectors: {} frame + {} entropy vectors generated and self-verified".format(
        len(vectors["frame_vectors"]), len(vectors["entropy_vectors"])))
    if stale:
        print("STALE generated files (run tools/sync_topology.py):\n  " + "\n  ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
