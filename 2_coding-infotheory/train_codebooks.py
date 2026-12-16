#!/usr/bin/env python3
"""
EcoGrid Sentinel v2.1 - Course 2: offline trainer for sector-profile canonical Huffman codebooks.

codec_v1 uses ONE static code derived from a Laplacian prior. Real sectors differ: a battery's SoC moves
by a tenth of a percent, a solar array's irradiance by watts, a filtration bay's TDS hardly at all. This
script learns one canonical Huffman code per sector profile from historical telemetry and writes
codebooks_v2.json, which tools/sync_topology.py turns into the C++, Java and JavaScript tables:

    id 0  codec_v1         Laplacian prior (codebook_v1.json, unchanged, always available)
    id 1  solar_bank       trained on SOLAR_BANK streams
    id 2  battery_vault    trained on BATTERY_VAULT streams
    id 3  filtration_bay   trained on FILTRATION_BAY streams

The id travels in the high nibble of the frame's key_id byte (authenticated as AAD). The RTU codes each
delta frame with codebook 0 AND its profile codebook and sends the shorter, so a trained book can never
make a frame bigger than v2.0 did.

Training data (deterministic, held out from the benchmark seed):
    python train_codebooks.py                       # simulated history: 3 sectors x 9 daylight hours x clear/dust
    python train_codebooks.py --csv history.csv     # real history: columns sector,node,seq,f0,f1,f2,f3,f4
                                                    # (e.g. \\copy from telemetry_readings, see README)

Deltas are taken exactly as the encoder takes them: every field of every non-key frame minus the same
field of the last key frame (seq % 8 == 0). Counts get +0.5 (Krichevsky-Trofimov) smoothing so every
symbol keeps a code, and the code length is capped at 15 bits.
"""
from __future__ import annotations

import argparse
import csv
import heapq
import json
import math
import os
import random
import sys
from typing import Dict, List, Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import entropy_and_fec_lab as lab  # noqa: E402

SECTORS = ("SOLAR_BANK", "BATTERY_VAULT", "FILTRATION_BAY")
NAMES = {"SOLAR_BANK": "solar_bank", "BATTERY_VAULT": "battery_vault", "FILTRATION_BAY": "filtration_bay"}
TRAIN_SEED = 1001


def symbol_of(delta: int) -> int:
    return delta - lab.DELTA_MIN if lab.DELTA_MIN <= delta <= lab.DELTA_MAX else lab.ESC_SYMBOL


def count_stream(stream: Sequence[Sequence[int]], counts: List[float]) -> int:
    ref = None
    n = 0
    for seq, fields in enumerate(stream):
        if seq % lab.KEYFRAME_INTERVAL == 0:
            ref = fields
            continue
        for f, r in zip(fields, ref):
            counts[symbol_of(lab.to_int16(f - r))] += 1
            n += 1
    return n


def huffman_lengths(weights: Sequence[float], limit: int = lab.MAX_CODE_LENGTH) -> List[int]:
    """Deterministic Huffman (ties by lowest symbol id); flattens the distribution until max length <= limit."""
    w = list(weights)
    for _ in range(64):
        heap = [(p, s, [s]) for s, p in enumerate(w)]
        heapq.heapify(heap)
        lengths = [0] * len(w)
        while len(heap) > 1:
            p1, t1, s1 = heapq.heappop(heap)
            p2, t2, s2 = heapq.heappop(heap)
            for s in s1 + s2:
                lengths[s] += 1
            heapq.heappush(heap, (p1 + p2, min(t1, t2), s1 + s2))
        if max(lengths) <= limit:
            assert abs(sum(2.0 ** -l for l in lengths) - 1.0) < 1e-12
            return lengths
        floor = max(w) * 2.0 ** -(limit - 2)
        w = [max(x, floor) for x in w]
    raise RuntimeError("could not meet the code length limit")


def simulated_history(rng: random.Random, frames: int) -> Dict[str, List[List[List[int]]]]:
    hist: Dict[str, List[List[List[int]]]] = {s: [] for s in SECTORS}
    for sector in SECTORS:
        for hour in (8.0, 9.5, 10.5, 11.5, 12.5, 13.5, 14.5, 15.5, 17.0):
            for dust in (False, True):
                hist[sector].append(lab.simulate_node_stream(sector, frames, rng, hour=hour, dust=dust))
    return hist


def csv_history(path: str) -> Dict[str, List[List[List[int]]]]:
    streams: Dict[tuple, List[tuple]] = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            key = (row["sector"].strip().upper(), row["node"].strip())
            streams.setdefault(key, []).append((int(row["seq"]), [int(row["f%d" % i]) for i in range(5)]))
    hist: Dict[str, List[List[List[int]]]] = {s: [] for s in SECTORS}
    for (sector, _node), rows in streams.items():
        if sector in hist:
            rows.sort()
            hist[sector].append([f for _seq, f in rows])
    return hist


def describe(lengths: Sequence[int], counts: Sequence[float]) -> dict:
    total = sum(counts)
    probs = [c / total for c in counts]
    h = -sum(p * math.log2(p) for p in probs if p > 0)
    avg = sum(p * l for p, l in zip(probs, lengths))
    return {"training_entropy_bits": round(h, 4), "expected_code_length_bits": round(avg, 4),
            "redundancy_bits": round(avg - h, 4)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", help="historical telemetry export (sector,node,seq,f0..f4)")
    ap.add_argument("--frames", type=int, default=1200, help="frames per simulated stream")
    ap.add_argument("--seed", type=int, default=TRAIN_SEED)
    ap.add_argument("--out", default=lab.CODEBOOKS_V2_PATH)
    ap.add_argument("--check", action="store_true", help="exit 1 if --out differs from a fresh training run")
    args = ap.parse_args(argv)

    hist = csv_history(args.csv) if args.csv else simulated_history(random.Random(args.seed), args.frames)
    books = [{"id": 0, "name": "codec_v1", "profile": None,
              "source": "codebook_v1.json (Laplacian prior, b = 1.6)", "bit_lengths": lab.load_codebook()}]
    for sector in SECTORS:
        counts = [0.5] * lab.NUM_SYMBOLS
        n = sum(count_stream(st, counts) for st in hist[sector])
        if n == 0:
            raise SystemExit("no training data for " + sector)
        lengths = huffman_lengths(counts)
        entry = {"id": lab.PROFILE_FOR_SECTOR[sector], "name": NAMES[sector], "profile": sector,
                 "source": ("csv:" + os.path.basename(args.csv)) if args.csv else
                           "simulated history, seed {}, {} streams x {} frames".format(args.seed, len(hist[sector]), args.frames),
                 "training_symbols": n, "bit_lengths": lengths}
        entry.update(describe(lengths, counts))
        books.append(entry)
    books.sort(key=lambda b: b["id"])
    doc = {"schema": "ecogrid-codebooks/v2",
           "description": "Canonical Huffman codebooks by id (frame key_id byte, high nibble). "
                          "Same alphabet as codec_v1: symbols 0..30 = delta -15..+15, 31 = ESC + 16-bit delta.",
           "canonical_rule": "sort symbols by (bit_length, symbol); code(0)=0; code(i)=(code(i-1)+1) << (len(i)-len(i-1))",
           "codebooks": books}
    text = json.dumps(doc, indent=2) + "\n"
    if args.check:
        with open(args.out, encoding="utf-8") as fh:
            same = fh.read() == text
        print("codebooks_v2.json is " + ("up to date" if same else "STALE: run python train_codebooks.py"))
        return 0 if same else 1
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    for b in books[1:]:
        print("codebook {} {:<15} {:>8,} symbols  H={:.3f}  L={:.3f} bits/symbol  max len {}".format(
            b["id"], b["name"], b["training_symbols"], b["training_entropy_bits"], b["expected_code_length_bits"],
            max(b["bit_lengths"])))
    print("wrote " + os.path.relpath(args.out, os.getcwd()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
