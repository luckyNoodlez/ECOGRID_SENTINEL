#!/usr/bin/env python3
"""
EcoGrid Sentinel v2.1 - mutation test of the XSD 1.1 assertion layer.

Validates campus_microgrid.xml against microgrid_schema.xsd (XSD 1.0) and microgrid_schema_v11.xsd (XSD 1.1),
then applies one realistic mistake at a time to an in-memory copy of the manifest and checks that:
  * the XSD 1.1 schema rejects it with the expected assertion (A1..A8), and
  * the XSD 1.0 schema accepts it - i.e. the mistake is only catchable by a co-constraint.

Exit 0 when every mutation is caught as expected. Needs `xmlschema` (pip install xmlschema).
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XML_DIR = os.path.join(ROOT, "5_database-sql-xml", "xml")
XML = os.path.join(XML_DIR, "campus_microgrid.xml")
XSD10 = os.path.join(XML_DIR, "microgrid_schema.xsd")
XSD11 = os.path.join(XML_DIR, "microgrid_schema_v11.xsd")


def sub_once(text, pattern, repl):
    new, n = re.subn(pattern, repl, text, count=1, flags=re.S)
    if n != 1:
        raise SystemExit("mutation pattern not found: " + pattern)
    return new


NODE = r'(<Node numericId="{id}" [^>]*>.*?</Node>)'


def in_node(node_id, pattern, repl):
    """Applies a substitution inside one <Node> element only."""
    def f(text):
        m = re.search(NODE.format(id=node_id) .replace('numericId="' + str(node_id) + '" ',
                                                        'numericId="' + str(node_id) + '"\\s+'), text, flags=re.S)
        if not m:
            raise SystemExit("node %s not found" % node_id)
        block = sub_once(m.group(1), pattern, repl)
        return text[:m.start(1)] + block + text[m.end(1):]
    return f


BINDINGS_END = "  </ServiceBindings>"
MUTATIONS = [
    ("A1", "solar node S1 declared in kWh", in_node(0, r"<CapacityUnit>kWp</CapacityUnit>", "<CapacityUnit>kWh</CapacityUnit>")),
    ("A2", "PM2.5 limit on battery B1", in_node(4, r'maxDoDPercent="80.0"', 'maxDoDPercent="80.0" maxPm25UgM3="180.0"')),
    ("A2", "filtration F1 without a TDS limit", in_node(8, r' maxTdsPpm="350.0"', "")),
    ("A3", "B2 SoC floor 15 % below the 20 % campus floor", in_node(5, r'minSoCPercent="20.0" maxDoDPercent="80.0"',
                                                                  'minSoCPercent="15.0" maxDoDPercent="85.0"')),
    ("A3", "B3 SoC floor + DoD = 110 %", in_node(6, r'minSoCPercent="20.0" maxDoDPercent="80.0"',
                                                 'minSoCPercent="30.0" maxDoDPercent="80.0"')),
    ("A4", "LiFePO4 B4 trip point 75 degC", in_node(7, r'maxTempC="50.0"', 'maxTempC="75.0"')),
    ("A4", "PV S2 trip point 90 degC", in_node(1, r'maxTempC="68.0"', 'maxTempC="90.0"')),
    ("A5", "F2 in MAINTENANCE but interlock unlocked (LOTO broken)", in_node(9, r'edgeInterlockLocked="true"',
                                                                             'edgeInterlockLocked="false"')),
    ("A5", "F3 locked while ACTIVE", in_node(10, r'edgeInterlockLocked="false"', 'edgeInterlockLocked="true"')),
    ("A6", "S4 capacity 140 kWp (total no longer 540)", in_node(3, r"<CapacityValue>135.0</CapacityValue>",
                                                               "<CapacityValue>140.0</CapacityValue>")),
    ("A7", "B1 addressed in the DMZ subnet", in_node(4, r'ipAddress="10.0.1.21"', 'ipAddress="10.0.2.21"')),
    ("A7", "F4 IPv6 outside fd00:ec0:1::/64", in_node(11, r'ipv6Address="fd00:ec0:1::34"', 'ipv6Address="fd00:ec0:9::34"')),
    ("A8", "binding with portFrom > portTo", lambda t: t.replace(BINDINGS_END,
        '    <Binding service="BAD_RANGE" zoneRef="ZONE_DMZ" host="10.0.2.11" protocol="tcp" portFrom="9000" portTo="8000"/>\n'
        + BINDINGS_END)),
    ("A8", "DB socket bound to a DMZ zone reference", lambda t: t.replace(BINDINGS_END,
        '    <Binding service="BAD_ZONE" zoneRef="ZONE_DMZ" host="10.0.3.21" protocol="tcp" portFrom="6432" portTo="6432"/>\n'
        + BINDINGS_END)),
    ("A8", "debug range 8000-9000 overlaps the NOC API 8443 on the gateway", lambda t: t.replace(BINDINGS_END,
        '    <Binding service="GW_DEBUG" zoneRef="ZONE_DMZ" host="10.0.2.10" protocol="tcp" portFrom="8000" portTo="9000"/>\n'
        + BINDINGS_END)),
    ("A8", "RTU S1 listener 5000-5005/udp overlaps the zone-wide downlink 5002", lambda t: t.replace(BINDINGS_END,
        '    <Binding service="S1_MODBUS" zoneRef="ZONE_OT" host="10.0.1.11" protocol="udp" portFrom="5000" portTo="5005"/>\n'
        + BINDINGS_END)),
]

ASSERT_IDS = ["A1", "A2", "A3", "A3", "A4", "A5", "A6", "A6", "A7", "A8", "A8"]   # xs:assert order in the schema


def main():
    try:
        import xmlschema  # type: ignore
    except ImportError:
        print("SKIP: xmlschema not installed (pip install xmlschema)")
        return 2
    s10 = xmlschema.XMLSchema10(XSD10)
    s11 = xmlschema.XMLSchema11(XSD11)
    asserts = s11.types["EcoGridTopologyType11"].assertions
    if len(asserts) != len(ASSERT_IDS):
        raise SystemExit("expected %d assertions, schema has %d" % (len(ASSERT_IDS), len(asserts)))
    path_to_id = {a.path: ASSERT_IDS[i] for i, a in enumerate(asserts)}
    base = open(XML, encoding="utf-8").read()
    fails = 0

    def report(ok, msg):
        nonlocal fails
        fails += 0 if ok else 1
        print(("PASS  " if ok else "FAIL  ") + msg)

    e10 = list(s10.iter_errors(base))
    e11 = list(s11.iter_errors(base))
    report(not e10, "manifest valid against XSD 1.0 (%d errors)" % len(e10))
    report(not e11, "manifest valid against XSD 1.1, %d assertions hold (%d errors)" % (len(asserts), len(e11)))
    for want, label, mutate in MUTATIONS:
        doc = mutate(base)
        if doc == base:
            raise SystemExit("mutation had no effect: " + label)
        got11 = sorted({path_to_id.get(getattr(e.validator, "path", None), "XSD1.0-rule") for e in s11.iter_errors(doc)})
        ok10 = not list(s10.iter_errors(doc))
        report(want in got11 and ok10, "%-3s %-66s XSD1.1 -> %s, XSD1.0 -> %s" % (
            want, label, ",".join(got11) or "valid", "valid" if ok10 else "INVALID"))
    total = 2 + len(MUTATIONS)
    print("%d/%d XSD 1.1 checks passed (%d mutations, each caught only by its co-constraint)" % (total - fails, total, len(MUTATIONS)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
