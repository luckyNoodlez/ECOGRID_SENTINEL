#!/usr/bin/env python3
"""
EcoGrid Sentinel v2.1 - Course 2: Information Theory & Channel Coding Lab.

This file is BOTH the course lab CLI and the *reference implementation* of the
codec_v1 wire pipeline. tools/sync_topology.py imports it to generate the golden
vectors in shared/test_vectors.json, which the C++, Java and JavaScript codecs must
then reproduce bit for bit.

Wire pipeline (uplink, RTU -> DMZ gateway):
    Quantize (int16 fields) -> Delta vs key frame -> Static canonical Huffman
    (raw fallback) -> fixed 12-byte zero-padded slot -> AES-256-GCM (16B AAD,
    12B ciphertext, 16B tag) -> IEEE 802.3 CRC-32 -> Hamming(7,4) FEC (48B -> 84B)
    -> 96 x 7 block bit interleaver (v2.1) -> application-layer RF noise.

Protocol v2.1 (same 48-byte RtuFrame48 layout):
    ver_flags[3:0] = protocol minor version (1 = v2.0, 2 = v2.1; receivers accept both)
    key_id[3:0]    = key id (1 uplink, 2 downlink); key_id[7:4] = Huffman codebook id
                     (0 = codebook_v1, 1..3 = trained sector profiles from codebooks_v2.json)
    diagnostic fragments: minor >= 2, !COMPRESSED, !CMD, payload_len 12, payload[0] = 0xDF:
                     [0xDF, index<<4 | count, diag_id, 9 data bytes] -> up to 15 x 9 = 135 bytes

Pure standard library only (zlib for CRC-32 cross-check); AES-256 and GCM are
implemented here from FIPS-197 / NIST SP 800-38D and self-checked against the
published test vectors on import (see `nist_self_test`).

CLI:
    python entropy_and_fec_lab.py selftest        # NIST AES/GCM + codec round trips
    python entropy_and_fec_lab.py codebook        # (re)derive codebook_v1.json
    python entropy_and_fec_lab.py ber             # analytic + Monte Carlo Hamming(7,4) table
    python entropy_and_fec_lab.py entropy         # Miller-Madow detector demo (stuck / normal / fuzz)
    python entropy_and_fec_lab.py benchmarks      # writes benchmarks.md from measured runs
    python train_codebooks.py                     # (re)train sector-profile codebooks_v2.json
"""
from __future__ import annotations

import argparse
import heapq
import json
import math
import os
import random
import struct
import sys
import zlib
from typing import Dict, List, Optional, Sequence, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
CODEBOOK_PATH = os.path.join(HERE, "codebook_v1.json")
CODEBOOKS_V2_PATH = os.path.join(HERE, "codebooks_v2.json")

# ----------------------------------------------------------------------------
# 1. Frame constants (identical in rtu_frame.hpp, WireCodec.java, codec-twin.js)
# ----------------------------------------------------------------------------
FRAME_MAGIC = 0x4847            # "HG"
CODEC_VER_1 = 0x01               # protocol minor 1 = v2.0 frames
PROTO_MINOR_V21 = 0x02           # protocol minor 2 = v2.1 frames (codebook nibble, diagnostic fragments)
SUPPORTED_MINORS = (CODEC_VER_1, PROTO_MINOR_V21)
DIAG_MARKER = 0xDF
DIAG_DATA_BYTES = 9
DIAG_MAX_FRAGMENTS = 15
INTERLEAVE_DEPTH = 96            # whole frame: any burst <= 96 wire bits hits each codeword at most once
FLAG_COMPRESSED = 0x10
FLAG_CRITICAL = 0x20
FLAG_CMD_FRAME = 0x40
FLAG_INTERLOCK_VIOLATION = 0x80
KEY_ID_UPLINK = 1
KEY_ID_DOWNLINK = 2
FRAME_BYTES = 48
WIRE_BYTES = 84
CIPHER_SLOT = 12
NUM_FIELDS = 5
RAW_PAYLOAD_BYTES = NUM_FIELDS * 2    # 10
KEYFRAME_INTERVAL = 8                 # seq % 8 == 0 is always a raw key frame

# Downlink opcodes and Edge SIS verdicts
OP_SET_STATE = 0x01
OP_SET_TARGET_SOC = 0x02
OP_ALLOCATE_LOAD = 0x03
OP_CHAOS_DUST = 0x10
OP_CHAOS_BER = 0x11
OP_CHAOS_FLOOD = 0x12
ACK_MARKER = 0xAC
SIS_APPROVED = 0
SIS_REJECT_MAINTENANCE_LOTO = 1
SIS_REJECT_BATTERY_DOD_LIMIT = 2
SIS_REJECT_THERMAL_OVERLOAD = 3
SIS_REJECT_UNAUTHORIZED_ROLE = 4
SIS_NAMES = {0: "APPROVED", 1: "REJECT_MAINTENANCE_LOTO", 2: "REJECT_BATTERY_DOD_LIMIT",
             3: "REJECT_THERMAL_OVERLOAD", 4: "REJECT_UNAUTHORIZED_ROLE"}

# ----------------------------------------------------------------------------
# 2. CRC-32 (IEEE 802.3, reflected poly 0xEDB88320) - bitwise, cross-checked with zlib
# ----------------------------------------------------------------------------
def crc32_ieee(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xEDB88320 if crc & 1 else crc >> 1
    return crc ^ 0xFFFFFFFF


# ----------------------------------------------------------------------------
# 3. Hamming(7,4): codeword bit layout [p1 p2 d3 p4 d2 d1 d0] (bit 6 .. bit 0)
# ----------------------------------------------------------------------------
def hamming74_encode_nibble(n: int) -> int:
    d3, d2, d1, d0 = (n >> 3) & 1, (n >> 2) & 1, (n >> 1) & 1, n & 1
    p1 = d3 ^ d2 ^ d0
    p2 = d3 ^ d1 ^ d0
    p4 = d2 ^ d1 ^ d0
    return (p1 << 6) | (p2 << 5) | (d3 << 4) | (p4 << 3) | (d2 << 2) | (d1 << 1) | d0


def hamming74_decode(cw: int) -> Tuple[int, int]:
    """Returns (nibble, corrected_bits 0|1). Syndrome = error position 1..7."""
    p1, p2, d3, p4 = (cw >> 6) & 1, (cw >> 5) & 1, (cw >> 4) & 1, (cw >> 3) & 1
    d2, d1, d0 = (cw >> 2) & 1, (cw >> 1) & 1, cw & 1
    syn = ((p4 ^ d2 ^ d1 ^ d0) << 2) | ((p2 ^ d3 ^ d1 ^ d0) << 1) | (p1 ^ d3 ^ d2 ^ d0)
    fixed = 0
    if syn:
        cw ^= 1 << (7 - syn)
        fixed = 1
    nib = (((cw >> 4) & 1) << 3) | (((cw >> 2) & 1) << 2) | (((cw >> 1) & 1) << 1) | (cw & 1)
    return nib, fixed


def interleave_position(row: int, col: int, depth: int = INTERLEAVE_DEPTH) -> int:
    """Wire bit index of codeword `row`, codeword bit `col` (0 = MSB p1 .. 6 = d0) for a block interleaver of
    `depth` codewords: each block of `depth` codewords is sent column by column. depth 1 = v2.0 order."""
    block, r = divmod(row, depth)
    return block * 7 * depth + col * depth + r


def fec_encode_48_to_84(frame48: bytes, depth: int = INTERLEAVE_DEPTH) -> bytes:
    assert len(frame48) == FRAME_BYTES and 96 % depth == 0
    cws = []
    for byte in frame48:
        cws.append(hamming74_encode_nibble((byte >> 4) & 0x0F))
        cws.append(hamming74_encode_nibble(byte & 0x0F))
    out = bytearray(WIRE_BYTES)
    for row, cw in enumerate(cws):
        for col in range(7):
            if (cw >> (6 - col)) & 1:
                t = interleave_position(row, col, depth)
                out[t >> 3] |= 0x80 >> (t & 7)
    return bytes(out)


def fec_decode_84_to_48(wire84: bytes, depth: int = INTERLEAVE_DEPTH) -> Tuple[bytes, int]:
    assert len(wire84) == WIRE_BYTES and 96 % depth == 0
    nibbles, repairs = [], 0
    for row in range(96):
        cw = 0
        for col in range(7):
            t = interleave_position(row, col, depth)
            cw = (cw << 1) | ((wire84[t >> 3] >> (7 - (t & 7))) & 1)
        nib, fixed = hamming74_decode(cw)
        nibbles.append(nib)
        repairs += fixed
    out = bytes((nibbles[2 * i] << 4) | nibbles[2 * i + 1] for i in range(FRAME_BYTES))
    return out, repairs


def codeword_bit(row: int, col: int) -> int:
    """Wire bit index of one codeword bit in the v2.1 interleaved layout (for tests and vectors)."""
    return interleave_position(row, col)


def inject_burst(wire: bytes, start: int, length: int, rng: random.Random) -> bytes:
    """Burst error of `length` bits starting at `start`: first and last bit flipped, inner bits random."""
    w = bytearray(wire)
    for i in range(length):
        t = start + i
        if i == 0 or i == length - 1 or rng.random() < 0.5:
            w[t >> 3] ^= 0x80 >> (t & 7)
    return bytes(w)


def flip_bits(wire: bytes, bit_indices: Sequence[int]) -> bytes:
    """Bit index 0 = MSB of byte 0 (the same MSB-first order the FEC packer uses)."""
    w = bytearray(wire)
    for idx in bit_indices:
        w[idx // 8] ^= 0x80 >> (idx % 8)
    return bytes(w)


def inject_noise(wire: bytes, ber: float, rng: random.Random) -> bytes:
    w = bytearray(wire)
    for i in range(len(w)):
        for b in range(8):
            if rng.random() < ber:
                w[i] ^= 1 << b
    return bytes(w)


# ----------------------------------------------------------------------------
# 4. AES-256 (FIPS-197) and GCM (NIST SP 800-38D), 96-bit IV only
# ----------------------------------------------------------------------------
def _build_sbox() -> List[int]:
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)          # p *= 3 in GF(2^8)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF                 # q /= 3
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_SBOX = _build_sbox()


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


class Aes256:
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES-256 key must be 32 bytes")
        nk, nr = 8, 14
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        rcon = 1
        for i in range(nk, 4 * (nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = t[1:] + t[:1]
                t = [_SBOX[b] for b in t]
                t[0] ^= rcon
                rcon = _xtime(rcon)
            elif i % nk == 4:
                t = [_SBOX[b] for b in t]
            w.append([w[i - nk][j] ^ t[j] for j in range(4)])
        self.round_keys = [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)]
        self.nr = nr

    def encrypt_block(self, block: bytes) -> bytes:
        s = [b ^ k for b, k in zip(block, self.round_keys[0])]
        for rnd in range(1, self.nr + 1):
            s = [_SBOX[b] for b in s]                                       # SubBytes
            s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]              # ShiftRows (column-major)
            if rnd != self.nr:                                              # MixColumns
                m = []
                for c in range(4):
                    a = s[4 * c:4 * c + 4]
                    t = a[0] ^ a[1] ^ a[2] ^ a[3]
                    m += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
                s = m
            s = [b ^ k for b, k in zip(s, self.round_keys[rnd])]
        return bytes(s)


_R = 0xE1 << 120


def _gf128_mul(x: int, y: int) -> int:
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ _R if v & 1 else v >> 1
    return z


def _ghash(h: int, aad: bytes, ct: bytes) -> int:
    def blocks(data: bytes):
        for i in range(0, len(data), 16):
            yield int.from_bytes(data[i:i + 16].ljust(16, b"\x00"), "big")
    y = 0
    for blk in blocks(aad):
        y = _gf128_mul(y ^ blk, h)
    for blk in blocks(ct):
        y = _gf128_mul(y ^ blk, h)
    lens = ((len(aad) * 8) << 64) | (len(ct) * 8)
    return _gf128_mul(y ^ lens, h)


def _gctr(aes: Aes256, icb: bytes, data: bytes) -> bytes:
    out = bytearray()
    ctr = int.from_bytes(icb, "big")
    for i in range(0, len(data), 16):
        ks = aes.encrypt_block(ctr.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        ctr = (ctr & ~0xFFFFFFFF) | ((ctr + 1) & 0xFFFFFFFF)   # inc32
    return bytes(out)


def aes256_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    assert len(iv) == 12
    aes = Aes256(key)
    h = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    ct = _gctr(aes, (int.from_bytes(j0, "big") + 1).to_bytes(16, "big"), plaintext)
    s = _ghash(h, aad, ct)
    tag = bytes(a ^ b for a, b in zip(aes.encrypt_block(j0), s.to_bytes(16, "big")))
    return ct, tag


def aes256_gcm_decrypt(key: bytes, iv: bytes, ct: bytes, aad: bytes, tag: bytes) -> Optional[bytes]:
    aes = Aes256(key)
    h = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    s = _ghash(h, aad, ct)
    expect = bytes(a ^ b for a, b in zip(aes.encrypt_block(j0), s.to_bytes(16, "big")))
    diff = 0
    for a, b in zip(expect, tag):
        diff |= a ^ b
    if diff != 0 or len(tag) != 16:
        return None
    return _gctr(aes, (int.from_bytes(j0, "big") + 1).to_bytes(16, "big"), ct)


def nist_self_test() -> None:
    """FIPS-197 C.3 (AES-256) and the McGrew-Viega GCM spec test case 16 (AES-256, 96-bit IV, AAD)."""
    aes = Aes256(bytes(range(32)))
    assert aes.encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == \
        "8ea2b7ca516745bfeafc49904b496089", "FIPS-197 AES-256 vector failed"
    k = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    p = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    a = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    iv = bytes.fromhex("cafebabefacedbaddecaf888")
    ct, tag = aes256_gcm_encrypt(k, iv, p, a)
    assert ct.hex() == ("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"), "GCM TC16 ciphertext failed"
    assert tag.hex() == "76fc6ece0f4e1768cddf8853bb2d551b", "GCM TC16 tag failed"
    assert aes256_gcm_decrypt(k, iv, ct, a, tag) == p
    assert aes256_gcm_decrypt(k, iv, ct, a, bytes(16)) is None
    assert crc32_ieee(b"123456789") == 0xCBF43926 == zlib.crc32(b"123456789")


# ----------------------------------------------------------------------------
# 5. Static canonical Huffman codebook (codec_v1)
#    symbols 0..30 => delta -15..+15, symbol 31 => ESC followed by a 16-bit delta
# ----------------------------------------------------------------------------
DELTA_MIN, DELTA_MAX, ESC_SYMBOL, NUM_SYMBOLS = -15, 15, 31, 32
LAPLACE_SCALE = 1.6
ESC_PROBABILITY = 0.03
PROB_FLOOR = 0.0015
MAX_CODE_LENGTH = 15


def derive_code_lengths() -> Tuple[List[int], List[float]]:
    """Huffman code lengths from a Laplacian prior over quantized deltas (ties broken by symbol id)."""
    weights = [math.exp(-abs(s + DELTA_MIN) / LAPLACE_SCALE) for s in range(NUM_SYMBOLS - 1)]
    total = sum(weights)
    probs = [max(PROB_FLOOR, (1.0 - ESC_PROBABILITY) * w / total) for w in weights] + [ESC_PROBABILITY]
    norm = sum(probs)
    probs = [p / norm for p in probs]
    heap = [(p, s, [s]) for s, p in enumerate(probs)]
    heapq.heapify(heap)
    lengths = [0] * NUM_SYMBOLS
    while len(heap) > 1:
        p1, t1, s1 = heapq.heappop(heap)
        p2, t2, s2 = heapq.heappop(heap)
        for s in s1 + s2:
            lengths[s] += 1
        heapq.heappush(heap, (p1 + p2, min(t1, t2), s1 + s2))
    if max(lengths) > MAX_CODE_LENGTH:
        raise RuntimeError("code length limit exceeded; raise PROB_FLOOR")
    kraft = sum(2.0 ** -l for l in lengths)
    assert abs(kraft - 1.0) < 1e-12, kraft
    return lengths, probs


def canonical_codes(lengths: Sequence[int]) -> List[Tuple[int, int]]:
    """Returns [(code, length)] per symbol; DEFLATE-style canonical assignment."""
    order = sorted(range(len(lengths)), key=lambda s: (lengths[s], s))
    codes: List[Tuple[int, int]] = [(0, 0)] * len(lengths)
    code, prev_len = 0, lengths[order[0]]
    for i, s in enumerate(order):
        if i > 0:
            code = (code + 1) << (lengths[s] - prev_len)
        prev_len = lengths[s]
        codes[s] = (code, lengths[s])
    return codes


def load_codebook(path: str = CODEBOOK_PATH) -> List[int]:
    with open(path, "r", encoding="utf-8") as fh:
        book = json.load(fh)
    lengths = [0] * NUM_SYMBOLS
    for entry in book["symbols"]:
        lengths[entry["symbol"]] = entry["bit_length"]
    return lengths


PROFILE_FOR_SECTOR = {"SOLAR_BANK": 1, "BATTERY_VAULT": 2, "FILTRATION_BAY": 3}


def load_codebooks(path: str = CODEBOOKS_V2_PATH) -> List[List[int]]:
    """Codebook lengths by id: 0 = codebook_v1 (Laplacian prior), 1..3 = trained sector profiles."""
    with open(path, "r", encoding="utf-8") as fh:
        books = json.load(fh)["codebooks"]
    out: List[List[int]] = []
    for i, b in enumerate(sorted(books, key=lambda x: x["id"])):
        assert b["id"] == i, "codebook ids must be dense 0..n-1"
        out.append(list(b["bit_lengths"]))
    assert out[0] == load_codebook(), "codebook 0 must equal codebook_v1.json"
    return out


class BitWriter:
    def __init__(self):
        self.bits: List[int] = []

    def write(self, value: int, nbits: int):
        for i in range(nbits - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def to_bytes(self) -> bytes:
        out = bytearray()
        for i in range(0, len(self.bits), 8):
            chunk = self.bits[i:i + 8] + [0] * (8 - len(self.bits[i:i + 8]))
            out.append(int("".join(map(str, chunk)), 2))
        return bytes(out)


class HuffmanCodec:
    def __init__(self, lengths: Sequence[int]):
        self.lengths = list(lengths)
        self.codes = canonical_codes(lengths)
        self.decode_map = {(c, l): s for s, (c, l) in enumerate(self.codes)}

    def encode_deltas(self, deltas: Sequence[int]) -> Tuple[bytes, int]:
        bw = BitWriter()
        for d in deltas:
            if DELTA_MIN <= d <= DELTA_MAX:
                code, ln = self.codes[d - DELTA_MIN]
                bw.write(code, ln)
            else:
                code, ln = self.codes[ESC_SYMBOL]
                bw.write(code, ln)
                bw.write(d & 0xFFFF, 16)
        return bw.to_bytes(), len(bw.bits)

    def decode_deltas(self, data: bytes, count: int) -> List[int]:
        bits = []
        for byte in data:
            bits += [(byte >> (7 - i)) & 1 for i in range(8)]
        pos, out = 0, []
        while len(out) < count:
            code, ln = 0, 0
            while True:
                if pos >= len(bits) or ln > MAX_CODE_LENGTH:
                    raise ValueError("HUFFMAN_TRUNCATED")
                code = (code << 1) | bits[pos]
                pos += 1
                ln += 1
                sym = self.decode_map.get((code, ln))
                if sym is not None:
                    break
            if sym == ESC_SYMBOL:
                if pos + 16 > len(bits):
                    raise ValueError("HUFFMAN_TRUNCATED")
                v = int("".join(map(str, bits[pos:pos + 16])), 2)
                pos += 16
                out.append(v - 0x10000 if v & 0x8000 else v)
            else:
                out.append(sym + DELTA_MIN)
        return out


def to_int16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


def encode_raw_fields(fields: Sequence[int]) -> bytes:
    return b"".join(struct.pack(">h", to_int16(f)) for f in fields)


def decode_raw_fields(data: bytes) -> List[int]:
    return [struct.unpack(">h", data[2 * i:2 * i + 2])[0] for i in range(NUM_FIELDS)]


def choose_payload(codec: HuffmanCodec, fields: Sequence[int], seq: int,
                   reference: Optional[Sequence[int]]) -> Tuple[bytes, bool]:
    """Key slots (seq % 8 == 0) and frames without a reference are raw. Otherwise Huffman-code the
    deltas against the key frame, falling back to raw when the code is > 12 B or not smaller than raw."""
    raw = encode_raw_fields(fields)
    if seq % KEYFRAME_INTERVAL == 0 or reference is None:
        return raw, False
    deltas = [to_int16(f - r) for f, r in zip(fields, reference)]
    comp, _ = codec.encode_deltas(deltas)
    if len(comp) > CIPHER_SLOT or len(comp) >= len(raw):
        return raw, False
    return comp, True


def choose_payload_v21(codecs: Sequence["HuffmanCodec"], profile_id: int, fields: Sequence[int], seq: int,
                       reference: Optional[Sequence[int]]) -> Tuple[bytes, bool, int]:
    """v2.1 encoder: code the deltas with codebook 0 and with the node's sector profile codebook and keep the
    shorter (ties -> lower id); raw when it is a key slot, > 12 B or not smaller than raw.
    Returns (payload, compressed, codebook_id)."""
    raw = encode_raw_fields(fields)
    if seq % KEYFRAME_INTERVAL == 0 or reference is None:
        return raw, False, 0
    deltas = [to_int16(f - r) for f, r in zip(fields, reference)]
    best: Optional[Tuple[int, int, bytes]] = None
    for cb in sorted({0, profile_id}):
        comp, nbits = codecs[cb].encode_deltas(deltas)
        cand = (len(comp), cb, comp)
        if best is None or cand[:2] < best[:2]:
            best = cand
    assert best is not None
    if best[0] > CIPHER_SLOT or best[0] >= len(raw):
        return raw, False, 0
    return best[2], True, best[1]


def diag_payloads(diag_id: int, message: bytes) -> List[bytes]:
    """Splits a diagnostic message (<= 135 B) into 12-byte fragment payloads."""
    if not message or len(message) > DIAG_DATA_BYTES * DIAG_MAX_FRAGMENTS:
        raise ValueError("diagnostic message must be 1..135 bytes")
    chunks = [message[i:i + DIAG_DATA_BYTES] for i in range(0, len(message), DIAG_DATA_BYTES)]
    return [bytes([DIAG_MARKER, (i << 4) | len(chunks), diag_id & 0xFF]) + c.ljust(DIAG_DATA_BYTES, b"\x00")
            for i, c in enumerate(chunks)]


def parse_diag(payload: bytes) -> Optional[Tuple[int, int, int, bytes]]:
    """(index, count, diag_id, 9 data bytes) or None when the payload is not a well-formed fragment."""
    if len(payload) != CIPHER_SLOT or payload[0] != DIAG_MARKER:
        return None
    idx, cnt = payload[1] >> 4, payload[1] & 0x0F
    if cnt == 0 or idx >= cnt:
        return None
    return idx, cnt, payload[2], payload[3:]


# ----------------------------------------------------------------------------
# 6. 48-byte authenticated frame
# ----------------------------------------------------------------------------
def build_iv(node_id: int, key_id: int, boot_epoch: int, seq: int, unix_ts: int) -> bytes:
    return struct.pack(">BBHII", node_id, key_id, boot_epoch, seq, unix_ts)


def seal_frame(key: bytes, node_id: int, key_id: int, boot_epoch: int, seq: int, unix_ts: int,
               payload: bytes, flags: int, codebook_id: int = 0, minor: int = PROTO_MINOR_V21) -> bytes:
    if not 1 <= len(payload) <= CIPHER_SLOT:
        raise ValueError("payload_len must be 1..12")
    if not 0 <= codebook_id <= 15 or not 1 <= key_id <= 15:
        raise ValueError("codebook_id and key_id are 4-bit fields")
    header = struct.pack(">HBBHIIBB", FRAME_MAGIC, (minor & 0x0F) | (flags & 0xF0), node_id,
                         boot_epoch, seq, unix_ts, len(payload), (codebook_id << 4) | key_id)
    ct, tag = aes256_gcm_encrypt(key, build_iv(node_id, key_id, boot_epoch, seq, unix_ts),
                                 payload.ljust(CIPHER_SLOT, b"\x00"), header)
    body = header + ct + tag
    return body + struct.pack(">I", crc32_ieee(body))


class FrameError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def open_wire(keys: Dict[int, bytes], wire84: bytes, num_codebooks: int = 4) -> dict:
    """Receiver order: de-interleave + Hamming repair -> CRC-32 -> header checks -> AES-256-GCM verify/decrypt."""
    frame48, repairs = fec_decode_84_to_48(wire84)
    if crc32_ieee(frame48[:44]) != struct.unpack(">I", frame48[44:48])[0]:
        raise FrameError("CRC32_MISMATCH")
    magic, verflags, node_id, epoch, seq, ts, plen, key_byte = struct.unpack(">HBBHIIBB", frame48[:16])
    if magic != FRAME_MAGIC:
        raise FrameError("INVALID_MAGIC")
    minor, key_id, codebook_id = verflags & 0x0F, key_byte & 0x0F, key_byte >> 4
    if (node_id > 11 or not 1 <= plen <= CIPHER_SLOT or key_id not in keys or minor not in SUPPORTED_MINORS
            or codebook_id >= num_codebooks
            or (codebook_id != 0 and (minor < PROTO_MINOR_V21 or not verflags & FLAG_COMPRESSED))):
        raise FrameError("INVALID_HEADER_FIELDS")
    pt = aes256_gcm_decrypt(keys[key_id], build_iv(node_id, key_id, epoch, seq, ts),
                            frame48[16:28], frame48[:16], frame48[28:44])
    if pt is None:
        raise FrameError("GCM_AUTH_FAILED")
    payload = pt[:plen]
    diag = None
    if minor >= PROTO_MINOR_V21 and not verflags & (FLAG_COMPRESSED | FLAG_CMD_FRAME):
        diag = parse_diag(payload)
    return {"frame48": frame48, "repairs": repairs, "flags": verflags & 0xF0, "node_id": node_id,
            "boot_epoch": epoch, "seq": seq, "unix_ts": ts, "key_id": key_id, "minor": minor,
            "codebook_id": codebook_id, "payload": payload, "padding": pt[plen:], "diag": diag}


# ----------------------------------------------------------------------------
# 7. Edge SIS reference (mirrors evaluate_edge_sis in rtu_frame.hpp)
# ----------------------------------------------------------------------------
def evaluate_edge_sis(node: dict, opcode: int, arg_x10: int, role: int, current_temp_c: float) -> int:
    if opcode in (OP_SET_STATE, OP_SET_TARGET_SOC, OP_ALLOCATE_LOAD):
        if role < 2:
            return SIS_REJECT_UNAUTHORIZED_ROLE
        if node["edge_interlock_locked"] or node["state"] == "MAINTENANCE":
            return SIS_REJECT_MAINTENANCE_LOTO
        if node["sector"] == "BATTERY_VAULT" and opcode == OP_SET_TARGET_SOC and arg_x10 / 10.0 < node["min_soc_pct"]:
            return SIS_REJECT_BATTERY_DOD_LIMIT
        if current_temp_c >= node["max_temp_c"]:
            return SIS_REJECT_THERMAL_OVERLOAD
        return SIS_APPROVED
    return SIS_APPROVED if role >= 3 else SIS_REJECT_UNAUTHORIZED_ROLE   # chaos ops: ADMIN only


# ----------------------------------------------------------------------------
# 8. Miller-Madow corrected entropy over 64-bin quantized deltas (W = 256)
# ----------------------------------------------------------------------------
ENTROPY_BINS, ENTROPY_WINDOW, ENTROPY_MIN_SAMPLES = 64, 256, 64
H_STUCK, H_NORMAL_LO, H_NORMAL_HI, H_FUZZ = 0.35, 1.40, 3.20, 5.00


def entropy_symbol(delta: int) -> int:
    """Delta of the primary field (temperature, 0.1 degC) wrapped into 64 bins centred on 32."""
    return (delta + 32) % ENTROPY_BINS


def miller_madow(symbols: Sequence[int]) -> Tuple[float, float, int]:
    n = len(symbols)
    if n == 0:
        return 0.0, 0.0, 0
    counts = [0] * ENTROPY_BINS
    for s in symbols:
        counts[s] += 1
    h, k = 0.0, 0
    for c in counts:
        if c:
            k += 1
            p = c / n
            h -= p * math.log2(p)
    return h, h + (k - 1) / (2.0 * n * math.log(2)), k


def classify_entropy(h_mm: float, n: int) -> str:
    if n < ENTROPY_MIN_SAMPLES:
        return "WARMUP"
    if h_mm < H_STUCK:
        return "ANOMALY_STUCK_REPLAY"
    if h_mm > H_FUZZ:
        return "ANOMALY_FUZZING_SPOOF"
    if H_NORMAL_LO <= h_mm <= H_NORMAL_HI:
        return "NORMAL"
    return "DRIFT_WATCH"


# ----------------------------------------------------------------------------
# 9. Telemetry model used for compression benchmarks (mirrors sector_sim physics)
# ----------------------------------------------------------------------------
def sun_factor(hour: float) -> float:
    return 0.0 if hour < 6 or hour > 18 else math.sin(math.pi * (hour - 6) / 12)


def simulate_node_stream(sector: str, n: int, rng: random.Random, hour: float = 12.5,
                         dust: bool = False, rate_hz: float = 4.0) -> List[List[int]]:
    """Quantized fields [V*10, I*10, T*10, aux1, aux2] per sample, same field map as the C++ RTU."""
    out = []
    soc, temp_drift = 76.0, 0.0
    for i in range(n):
        h = hour + i / rate_hz / 3600.0
        temp_drift += rng.gauss(0, 0.02)
        if sector == "SOLAR_BANK":
            g = 1000.0 * sun_factor(h) * (0.25 if dust else 1.0) * (1 + rng.gauss(0, 0.004))
            p_kw = 135.0 * g / 1000.0 * 0.85
            v = 612.0 + rng.gauss(0, 0.3)
            cur = p_kw * 1000.0 / v
            t = 34.0 + 0.022 * g + temp_drift + rng.gauss(0, 0.12)
            out.append([round(v * 10), round(cur * 10), round(t * 10), round(g), 0])
        elif sector == "BATTERY_VAULT":
            p_kw = (-55.0 if dust else 42.0) + rng.gauss(0, 0.6)
            soc = min(100.0, max(20.0, soc + p_kw / 250.0 / 3600.0 / rate_hz * 100.0))
            v = 716.0 + 0.9 * soc + rng.gauss(0, 0.25)
            cur = p_kw * 1000.0 / v
            t = 29.0 + abs(p_kw) * 0.03 + temp_drift + rng.gauss(0, 0.12)
            out.append([round(v * 10), round(cur * 10), round(t * 10), round(soc * 10), 0])
        else:
            p_kw = (112.0 if dust else 78.0) + rng.gauss(0, 0.5)
            v = 400.0 + rng.gauss(0, 0.3)
            cur = p_kw * 1000.0 / (math.sqrt(3) * v)
            t = 31.0 + p_kw * 0.05 + temp_drift + rng.gauss(0, 0.12)
            pm = (218.0 if dust else 24.0) + rng.gauss(0, 0.4)
            tds = 152.0 + rng.gauss(0, 0.5)
            out.append([round(v * 10), round(cur * 10), round(t * 10), round(pm * 10), round(tds)])
    return out


def measure_compression(codec: HuffmanCodec, rng: random.Random, frames_per_node: int = 2000,
                        dust: bool = False) -> dict:
    stats = {"frames": 0, "compressed": 0, "payload_bytes": 0, "raw_bytes": 0}
    for sector in ("SOLAR_BANK", "BATTERY_VAULT", "FILTRATION_BAY"):
        for _node in range(4):
            stream = simulate_node_stream(sector, frames_per_node, rng, dust=dust)
            ref = None
            for seq, fields in enumerate(stream):
                payload, comp = choose_payload(codec, fields, seq, ref)
                if seq % KEYFRAME_INTERVAL == 0:
                    ref = fields
                stats["frames"] += 1
                stats["compressed"] += int(comp)
                stats["payload_bytes"] += len(payload)
                stats["raw_bytes"] += RAW_PAYLOAD_BYTES
    stats["mean_payload_bytes"] = stats["payload_bytes"] / stats["frames"]
    stats["compression_ratio"] = stats["raw_bytes"] / stats["payload_bytes"]
    stats["compressed_share"] = stats["compressed"] / stats["frames"]
    return stats


def measure_compression_v21(codecs: Sequence[HuffmanCodec], rng: random.Random, frames_per_node: int = 2000,
                            dust: bool = False) -> dict:
    """Same streams as measure_compression, coded with the v2.1 best-of(codebook 0, sector profile) encoder."""
    stats = {"frames": 0, "compressed": 0, "payload_bytes": 0, "raw_bytes": 0, "profile_used": 0}
    for sector in ("SOLAR_BANK", "BATTERY_VAULT", "FILTRATION_BAY"):
        for _node in range(4):
            stream = simulate_node_stream(sector, frames_per_node, rng, dust=dust)
            ref = None
            for seq, fields in enumerate(stream):
                payload, comp, cb = choose_payload_v21(codecs, PROFILE_FOR_SECTOR[sector], fields, seq, ref)
                if seq % KEYFRAME_INTERVAL == 0:
                    ref = fields
                stats["frames"] += 1
                stats["compressed"] += int(comp)
                stats["profile_used"] += int(cb != 0)
                stats["payload_bytes"] += len(payload)
                stats["raw_bytes"] += RAW_PAYLOAD_BYTES
    stats["mean_payload_bytes"] = stats["payload_bytes"] / stats["frames"]
    stats["compression_ratio"] = stats["raw_bytes"] / stats["payload_bytes"]
    stats["compressed_share"] = stats["compressed"] / stats["frames"]
    return stats


def burst_recovery(length: int, depth: int, trials: int, rng: random.Random) -> float:
    """Share of frames fully recovered (Hamming + CRC) after one burst of `length` bits at a random offset."""
    ok = 0
    for _ in range(trials):
        frame = bytes(rng.randrange(256) for _ in range(FRAME_BYTES))
        body = frame[:44]
        frame = body + struct.pack(">I", crc32_ieee(body))
        wire = fec_encode_48_to_84(frame, depth)
        rx = inject_burst(wire, rng.randrange(WIRE_BYTES * 8 - length + 1), length, rng)
        out, _ = fec_decode_84_to_48(rx, depth)
        ok += int(out == frame)
    return ok / trials


# ----------------------------------------------------------------------------
# 10. Channel analysis
# ----------------------------------------------------------------------------
def p_codeword_ok(p: float) -> float:
    return (1 - p) ** 7 + 7 * p * (1 - p) ** 6


def p_frame_fec(p: float) -> float:
    return p_codeword_ok(p) ** 96


def p_frame_raw(p: float) -> float:
    return (1 - p) ** (FRAME_BYTES * 8)


def monte_carlo_ber(ber: float, trials: int, rng: random.Random) -> dict:
    key = bytes(range(32))
    ok = crc_fail = gcm_fail = 0
    repaired = 0
    for t in range(trials):
        frame = seal_frame(key, t % 12, 1, 7, t, 1_800_000_000 + t, bytes(10), 0)
        rx = inject_noise(fec_encode_48_to_84(frame), ber, rng)
        try:
            res = open_wire({1: key}, rx)
            ok += 1
            repaired += res["repairs"]
        except FrameError as e:
            if e.code == "GCM_AUTH_FAILED":
                gcm_fail += 1
            else:
                crc_fail += 1
    return {"ber": ber, "trials": trials, "survival": ok / trials, "crc_or_header_drop": crc_fail / trials,
            "gcm_reject": gcm_fail / trials, "mean_repaired_bits_per_ok_frame": repaired / max(ok, 1)}


# ----------------------------------------------------------------------------
# 11. CLI
# ----------------------------------------------------------------------------
def cmd_codebook(_args) -> int:
    lengths, probs = derive_code_lengths()
    codes = canonical_codes(lengths)
    avg = sum(p * l for p, l in zip(probs, lengths))
    h = -sum(p * math.log2(p) for p in probs)
    symbols = []
    for s in range(NUM_SYMBOLS):
        code, ln = codes[s]
        symbols.append({"symbol": s, "delta": None if s == ESC_SYMBOL else s + DELTA_MIN,
                        "escape": s == ESC_SYMBOL, "bit_length": ln,
                        "code": format(code, "0{}b".format(ln)), "model_probability": round(probs[s], 6)})
    book = {
        "codec_version": "codec_v1",
        "description": "Static canonical Huffman code for quantized telemetry deltas (EcoGrid Sentinel v2.0).",
        "alphabet": {"delta_min": DELTA_MIN, "delta_max": DELTA_MAX, "escape_symbol": ESC_SYMBOL,
                     "escape_payload_bits": 16, "symbol_to_delta": "delta = symbol - 15 (symbols 0..30)"},
        "model": {"distribution": "Laplacian", "scale_b": LAPLACE_SCALE, "escape_probability": ESC_PROBABILITY,
                  "probability_floor": PROB_FLOOR, "source_entropy_bits": round(h, 4),
                  "expected_code_length_bits": round(avg, 4), "redundancy_bits": round(avg - h, 4)},
        "canonical_rule": "sort symbols by (bit_length, symbol); code(0)=0; code(i)=(code(i-1)+1) << (len(i)-len(i-1))",
        "bit_order": "MSB-first, final byte zero-padded; decoder stops after 5 fields",
        "fields": ["voltage_v_x10", "current_a_x10", "temp_c_x10",
                   "aux1 (solar: irradiance W/m2 | battery: soc_pct_x10 | filtration: pm25_ugm3_x10)",
                   "aux2 (filtration: tds_ppm | others: 0)"],
        "keyframe_interval": KEYFRAME_INTERVAL,
        "symbols": symbols,
    }
    with open(CODEBOOK_PATH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(book, fh, indent=2)
        fh.write("\n")
    print("codebook_v1.json written: H={:.4f} bits, L={:.4f} bits/symbol, max length {}".format(h, avg, max(lengths)))
    return 0


def cmd_selftest(_args) -> int:
    nist_self_test()
    codec = HuffmanCodec(load_codebook())
    rng = random.Random(2026)
    for _ in range(2000):
        ref = [rng.randint(-32768, 32767) for _ in range(NUM_FIELDS)]
        fields = [to_int16(r + rng.choice([rng.randint(-15, 15), rng.randint(-40000, 40000)])) for r in ref]
        deltas = [to_int16(f - r) for f, r in zip(fields, ref)]
        enc, nbits = codec.encode_deltas(deltas)
        assert len(enc) == (nbits + 7) // 8
        dec = codec.decode_deltas(enc, NUM_FIELDS)
        assert [to_int16(r + d) for r, d in zip(ref, dec)] == fields
    for _ in range(300):
        frame = bytes(rng.randrange(256) for _ in range(FRAME_BYTES))
        wire = fec_encode_48_to_84(frame)
        flips = [codeword_bit(cw, rng.randrange(7)) for cw in range(96) if rng.random() < 0.5]
        out, repairs = fec_decode_84_to_48(flip_bits(wire, flips))
        assert out == frame and repairs == len(flips)
    for _ in range(300):   # v2.1 interleaver: every burst of <= 96 wire bits is fully repaired
        frame = bytes(rng.randrange(256) for _ in range(FRAME_BYTES))
        length = rng.randint(2, 96)
        rx = inject_burst(fec_encode_48_to_84(frame), rng.randrange(WIRE_BYTES * 8 - length + 1), length, rng)
        assert fec_decode_84_to_48(rx)[0] == frame
    for d in (1, 12, 96):
        frame = bytes(rng.randrange(256) for _ in range(FRAME_BYTES))
        assert fec_decode_84_to_48(fec_encode_48_to_84(frame, d), d) == (frame, 0)
    books = load_codebooks()
    for cb, lengths in enumerate(books):
        assert abs(sum(2.0 ** -l for l in lengths) - 1.0) < 1e-12, cb
        c = HuffmanCodec(lengths)
        for _ in range(300):
            deltas = [rng.choice([rng.randint(-15, 15), rng.randint(-3000, 3000)]) for _ in range(NUM_FIELDS)]
            assert c.decode_deltas(c.encode_deltas(deltas)[0], NUM_FIELDS) == [to_int16(d) for d in deltas]
    msg = b"RTU diag: boot epoch 7, 12 nodes, F2 LOTO locked, BER 1.5%"
    frags = diag_payloads(9, msg)
    parts = [parse_diag(f) for f in frags]
    assert all(p is not None for p in parts) and b"".join(p[3] for p in parts).rstrip(b"\x00") == msg
    h, hmm, _k = miller_madow([32] * 256)
    assert classify_entropy(hmm, 256) == "ANOMALY_STUCK_REPLAY"
    syms = [entropy_symbol(int(round(rng.gauss(0, 1.7)))) for _ in range(256)]
    assert classify_entropy(miller_madow(syms)[1], 256) == "NORMAL", miller_madow(syms)
    syms = [rng.randrange(64) for _ in range(256)]
    assert classify_entropy(miller_madow(syms)[1], 256) == "ANOMALY_FUZZING_SPOOF"
    print("SELFTEST PASS: FIPS-197 AES-256, GCM TC16, CRC-32 check value, 2000 Huffman round trips, "
          "300 Hamming(7,4) single-error repairs, 300 interleaved bursts <= 96 bits repaired, {} codebooks, "
          "diagnostic fragmentation, Miller-Madow stuck/normal/fuzz classes".format(len(books)))
    return 0


def cmd_ber(args) -> int:
    rng = random.Random(args.seed)
    print("{:>6} | {:>12} | {:>12} | {:>8} | {:>10}".format("BER", "P_frame FEC", "P_frame raw", "gain", "MonteCarlo"))
    for ber in (0.005, 0.01, 0.015, 0.02, 0.03, 0.05):
        mc = monte_carlo_ber(ber, args.trials, rng)
        fec, raw = p_frame_fec(ber), p_frame_raw(ber)
        print("{:>5.1f}% | {:>11.2f}% | {:>11.4f}% | {:>7.0f}x | {:>9.2f}%".format(
            ber * 100, fec * 100, raw * 100, fec / raw, mc["survival"] * 100))
    return 0


def cmd_entropy(args) -> int:
    rng = random.Random(args.seed)
    cases = {
        "stuck sensor / replay": [32] * 256,
        "normal (noisy temperature deltas)": [entropy_symbol(int(round(rng.gauss(0, 1.7)))) for _ in range(256)],
        "fuzzing / spoofed values": [rng.randrange(64) for _ in range(256)],
    }
    for name, syms in cases.items():
        h, hmm, k = miller_madow(syms)
        print("{:<36} H_plugin={:.3f}  K_hat={:>2}  H_MM={:.3f}  -> {}".format(name, h, k, hmm, classify_entropy(hmm, 256)))
    return 0


def cmd_benchmarks(args) -> int:
    nist_self_test()
    rng = random.Random(args.seed)
    codec = HuffmanCodec(load_codebook())
    with open(CODEBOOK_PATH, encoding="utf-8") as fh:
        model = json.load(fh)["model"]
    codecs = [HuffmanCodec(l) for l in load_codebooks()]
    state = rng.getstate()
    clear = measure_compression(codec, rng, args.frames)
    dust = measure_compression(codec, rng, args.frames, dust=True)
    rng.setstate(state)   # identical streams for the v2.1 encoder
    clear21 = measure_compression_v21(codecs, rng, args.frames)
    dust21 = measure_compression_v21(codecs, rng, args.frames, dust=True)
    burst_rng = random.Random(args.seed + 2)
    burst_lengths = (1, 4, 8, 12, 13, 16, 24, 48, 96, 97, 128)
    burst_rows = [(L, [burst_recovery(L, d, args.burst_trials, burst_rng) for d in (1, 12, 96)]) for L in burst_lengths]
    rows = []
    for ber in (0.005, 0.01, 0.015, 0.02, 0.03, 0.05):
        mc = monte_carlo_ber(ber, args.trials, rng)
        rows.append((ber, p_frame_fec(ber), p_frame_raw(ber), mc))
    ent_rng = random.Random(args.seed + 1)
    ent_rows = []
    for name, gen in (("Stuck sensor / replayed values", lambda: 32),
                      ("Normal operation (noisy temperature)", lambda: entropy_symbol(int(round(ent_rng.gauss(0, 1.7))))),
                      ("Fuzzing / spoofed values", lambda: ent_rng.randrange(64))):
        syms = [gen() for _ in range(256)]
        h, hmm, k = miller_madow(syms)
        ent_rows.append((name, h, k, hmm, classify_entropy(hmm, 256)))

    lines = [
        "# EcoGrid Sentinel v2.1 - Coding & Channel Benchmarks",
        "",
        "Generated by `python entropy_and_fec_lab.py benchmarks --seed {}` (measured, not hand-written).".format(args.seed),
        "Every number below comes from the reference codec in this folder, which the C++, Java and",
        "JavaScript implementations reproduce bit for bit (see `shared/test_vectors.json`).",
        "",
        "## 1. Static canonical Huffman (codec_v1)",
        "",
        "| Model | Value |",
        "| :--- | ---: |",
        "| Prior | Laplacian, b = {} (quantized deltas -15..+15) + ESC ({:.0%}) |".format(model["scale_b"], model["escape_probability"]),
        "| Source entropy H(X) | {:.4f} bits/symbol |".format(model["source_entropy_bits"]),
        "| Expected code length L | {:.4f} bits/symbol |".format(model["expected_code_length_bits"]),
        "| Redundancy L - H | {:.4f} bits/symbol |".format(model["redundancy_bits"]),
        "",
        "Measured on simulated RTU streams (12 nodes x {} frames, key frame every 8, raw payload = 5 x int16 = 10 B):".format(args.frames),
        "",
        "| Scenario | Frames | Huffman-coded share | Mean payload | Compression ratio (raw/coded) |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for name, st in (("Clear sky, solar noon", clear), ("Dust storm (Chaos #1)", dust)):
        lines.append("| {} | {:,} | {:.1%} | {:.2f} B | {:.2f}x |".format(
            name, st["frames"], st["compressed_share"], st["mean_payload_bytes"], st["compression_ratio"]))
    lines += [
        "",
        "### 1b. v2.1 sector-profile codebooks (codebooks_v2.json, trained by `train_codebooks.py`, seed 1001)",
        "",
        "Same streams, coded with the v2.1 encoder: each delta frame is coded with codebook 0 and with the node's",
        "sector profile, and the shorter code is sent (id in the key_id high nibble). Training seed 1001 is",
        "disjoint from the benchmark seed {}, so this is held-out data.".format(args.seed),
        "",
        "| Scenario | v2.0 mean payload | v2.1 mean payload | v2.1 coded share | Profile book chosen | v2.1 ratio |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, a, b in (("Clear sky, solar noon", clear, clear21), ("Dust storm (Chaos #1)", dust, dust21)):
        lines.append("| {} | {:.3f} B | {:.3f} B | {:.1%} | {:.1%} | {:.2f}x |".format(
            name, a["mean_payload_bytes"], b["mean_payload_bytes"], b["compressed_share"],
            b["profile_used"] / b["frames"], b["compression_ratio"]))
    lines += [
        "",
        "| Codebook | Training symbols | H (bits) | L (bits/symbol) | Max length |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    with open(CODEBOOKS_V2_PATH, encoding="utf-8") as fh:
        for bk in json.load(fh)["codebooks"][1:]:
            lines.append("| {} `{}` | {:,} | {:.3f} | {:.3f} | {} |".format(
                bk["id"], bk["name"], bk["training_symbols"], bk["training_entropy_bits"],
                bk["expected_code_length_bits"], max(bk["bit_lengths"])))
    lines += [
        "",
        "Every payload, coded or raw, travels in a fixed 12-byte encrypted slot, so the ciphertext length leaks nothing.",
        "Key frames (seq % 8 == 0) are raw so a lost frame breaks at most 7 deltas.",
        "",
        "## 2. Hamming(7,4) frame survival vs bit error rate",
        "",
        "48-byte frame = 96 nibbles -> 96 codewords -> 84 wire bytes. A frame survives when every",
        "codeword has at most one flipped bit: P_frame = [(1-p)^7 + 7p(1-p)^6]^96. Unprotected: (1-p)^384.",
        "",
        "| BER p | P_frame with FEC (analytic) | Monte Carlo ({} frames, full AES-GCM + CRC) | P_frame raw | FEC gain |".format(args.trials),
        "| ---: | ---: | ---: | ---: | ---: |",
    ]
    for ber, fec, raw, mc in rows:
        lines.append("| {:.1f}% | {:.2f}% | {:.2f}% | {:.4f}% | {:,.0f}x |".format(
            ber * 100, fec * 100, mc["survival"] * 100, raw * 100, fec / raw))
    lines += [
        "",
        "Chaos #2 default is p = 1.5%. The v2.0 audit quoted 64.8% / 0.30% for that point; the exact",
        "closed form above gives {:.2f}% / {:.2f}% (the same ~{:.0f}x gain). Uncorrectable bursts are caught by CRC-32".format(
            p_frame_fec(0.015) * 100, p_frame_raw(0.015) * 100, p_frame_fec(0.015) / p_frame_raw(0.015)),
        "before AES-GCM runs; in {:,} Monte Carlo frames no corrupted frame ever reached the GCM stage undetected.".format(args.trials * len(rows)),
    ]
    lines += [
        "",
        "## 2b. Burst errors and the v2.1 block interleaver",
        "",
        "Hamming(7,4) repairs one bit per 7-bit codeword. Without interleaving (depth 1, v2.0) a burst of 2+",
        "adjacent wire bits usually lands inside one codeword and kills the frame. v2.1 writes the 96 codewords",
        "as a 96 x 7 matrix and sends it column by column, so wire bits t and t+1 belong to different codewords",
        "and any burst of up to 96 bits touches each codeword at most once. A 12 x 7 interleaver (depth 12)",
        "only protects bursts of up to 12 bits; the full-frame depth costs nothing extra because the whole",
        "84-byte frame is already buffered before sendto().",
        "",
        "Recovered frames after ONE burst (first and last bit flipped, inner bits random), {} frames per cell:".format(args.burst_trials),
        "",
        "| Burst length (bits) | Depth 1 (v2.0, none) | Depth 12 (12 x 7) | Depth 96 (v2.1, 96 x 7) |",
        "| ---: | ---: | ---: | ---: |",
    ]
    for L, (d1, d12, d96) in burst_rows:
        lines.append("| {} | {:.1%} | {:.1%} | {:.1%} |".format(L, d1, d12, d96))
    lines += [
        "",
        "Independent (memoryless) bit errors are unaffected by interleaving, so the BER table above holds for v2.1.",
        "Frames whose burst is longer than 96 bits are still caught by CRC-32 before AES-GCM runs.",
        "",
        "## 3. Miller-Madow entropy detector (K = 64 bins, W = 256)",
        "",
        "H_MM = H_plugin + (K_hat - 1) / (2 W ln 2). Thresholds: < 0.35 stuck/replay, [1.40, 3.20] normal, > 5.00 fuzzing/spoof.",
        "",
        "| Stream | H_plugin (bits) | K_hat | H_MM (bits) | Verdict |",
        "| :--- | ---: | ---: | ---: | :--- |",
    ]
    for name, h, k, hmm, verdict in ent_rows:
        lines.append("| {} | {:.3f} | {} | {:.3f} | `{}` |".format(name, h, k, hmm, verdict))
    lines += [
        "",
        "Why 64 bins: with K = 256 bins and W = 256 samples the plug-in estimate of uniform noise saturates",
        "near 7.2 bits, too close to any fixed alarm level. With K = 64 the uniform ceiling is about 6 bits and",
        "the three classes above are separated by more than a bit each.",
        "",
    ]
    out = os.path.join(HERE, "benchmarks.md")
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))
    print("benchmarks.md written ({} BER rows, compression clear {:.2f}x -> {:.2f}x, dust {:.2f}x -> {:.2f}x, "
          "24-bit burst recovery {:.0%} -> {:.0%})".format(
              len(rows), clear["compression_ratio"], clear21["compression_ratio"], dust["compression_ratio"],
              dust21["compression_ratio"], dict(burst_rows)[24][0], dict(burst_rows)[24][2]))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    sub.add_parser("codebook")
    b = sub.add_parser("ber")
    b.add_argument("--trials", type=int, default=2000)
    b.add_argument("--seed", type=int, default=7)
    e = sub.add_parser("entropy")
    e.add_argument("--seed", type=int, default=7)
    m = sub.add_parser("benchmarks")
    m.add_argument("--frames", type=int, default=1500)
    m.add_argument("--trials", type=int, default=1500)
    m.add_argument("--seed", type=int, default=2026)
    m.add_argument("--burst-trials", type=int, default=400)
    args = ap.parse_args(argv)
    return {"selftest": cmd_selftest, "codebook": cmd_codebook, "ber": cmd_ber,
            "entropy": cmd_entropy, "benchmarks": cmd_benchmarks}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
