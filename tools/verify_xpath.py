#!/usr/bin/env python3
"""Run every XPath query in 5_database-sql-xml/xml/xpath_queries.md against campus_microgrid.xml.

Each ```xpath block starts with a `(: expect: VALUE :)` comment. Queries are evaluated with the XPath 2.0
engine `elementpath` (installed with `xmlschema`); results are normalised to text before comparison
(booleans -> true/false, integral numbers without a decimal point, sequences joined with commas).
"""
from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "5_database-sql-xml" / "xml" / "xpath_queries.md"
XML = ROOT / "5_database-sql-xml" / "xml" / "campus_microgrid.xml"
NS = {"eg": "urn:ecogrid:sentinel:v2", "xs": "http://www.w3.org/2001/XMLSchema"}


def norm(v) -> str:
    if isinstance(v, list):
        return ",".join(norm(x) for x in v)
    if isinstance(v, bool):
        return "true" if v else "false"
    if hasattr(v, "value") and not isinstance(v, (str, int, float)):  # attribute nodes
        v = v.value
    if isinstance(v, (int, float)) or type(v).__name__ in ("Decimal", "Integer"):
        f = float(v)
        return str(int(f)) if f.is_integer() else repr(f)
    return str(v)


def main() -> int:
    try:
        import elementpath
    except ImportError:
        print("elementpath not installed (pip install xmlschema)")
        return 2
    root = ET.parse(XML).getroot()
    blocks = re.findall(r"```xpath\n\(: expect: (.*?) :\)\n(.*?)\n```", DOC.read_text(encoding="utf-8"), re.S)
    fails = 0
    for i, (expect, query) in enumerate(blocks, 1):
        try:
            got = norm(elementpath.select(root, query.strip(), namespaces=NS, parser=elementpath.XPath2Parser))
        except Exception as exc:  # noqa: BLE001 - report any engine error as a failure
            got = f"ERROR {exc}"
        ok = got == expect.strip()
        fails += not ok
        print(f"  [{'PASS' if ok else 'FAIL'}] Q{i:<2} = {got:<32} {'' if ok else '(expected ' + expect + ')'}")
    print(f"{len(blocks) - fails}/{len(blocks)} XPath audit queries return the documented result")
    return 1 if fails or not blocks else 0


if __name__ == "__main__":
    sys.exit(main())
