#!/usr/bin/env python3
"""EcoGrid Sentinel v2.0 - offline ZBFW conduit verifier (Course 3).

Parses 3_network-cisco/cisco_ios_acls.cfg (interfaces -> zones, IPv4/IPv6 ACLs, inspect class-maps,
policy-maps, zone-pairs, vty access-class) and evaluates a fixed IEC 62443 conduit test matrix with
the same semantics as IOS ZBFW:

  * intra-zone traffic is not filtered;
  * inter-zone traffic with no zone-pair is dropped (implicit deny);
  * otherwise the zone-pair's inspect policy is walked class by class; a class-map matches when
    one of its ACLs *permits* the packet (first-match ACL semantics); `inspect` -> allowed and a
    stateful session is created, `class-default drop` -> dropped;
  * a reply packet is allowed only if the forward flow would have been inspected;
  * traffic to the router itself (self zone, no self zone-pair) is only checked here for SSH,
    against the vty access-class.

    python tools/verify_acl_matrix.py           # check, exit 1 on any mismatch
    python tools/verify_acl_matrix.py --write   # also regenerate 3_network-cisco/verification_matrix.md
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = ROOT / "3_network-cisco" / "cisco_ios_acls.cfg"
MATRIX = ROOT / "3_network-cisco" / "verification_matrix.md"


@dataclass
class Ace:
    action: str
    proto: str
    src: object
    dst: object
    dport: int | None
    text: str


@dataclass
class Config:
    zones: dict = field(default_factory=dict)          # interface subnet -> zone
    self_addrs: set = field(default_factory=set)
    acls: dict = field(default_factory=dict)           # name -> [Ace]
    std_acls: dict = field(default_factory=dict)       # name -> [(action, network)]
    class_maps: dict = field(default_factory=dict)     # name -> [acl names]
    policies: dict = field(default_factory=dict)       # name -> [(class, action)]
    zone_pairs: dict = field(default_factory=dict)     # (src, dst) -> (name, policy)
    vty_v4: str | None = None
    vty_v6: str | None = None


def wildcard_net(addr: str, wild: str):
    mask = ".".join(str(255 - int(o)) for o in wild.split("."))
    return ipaddress.ip_network(f"{addr}/{mask}", strict=False)


def parse_addr(tokens: list[str], i: int):
    """Return (network, next_index) for an IOS address spec starting at tokens[i]."""
    t = tokens[i]
    if t == "any":
        return None, i + 1
    if t == "host":
        return ipaddress.ip_network(tokens[i + 1]), i + 2
    if "/" in t:
        return ipaddress.ip_network(t, strict=False), i + 1
    return wildcard_net(t, tokens[i + 1]), i + 2


def parse(text: str) -> Config:
    cfg = Config()
    ctx, name = None, None
    iface_zone, iface_nets = None, []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("!"):
            continue
        indented = line.startswith(" ")
        tok = line.split()
        if not indented:
            if ctx == "iface" and iface_zone:
                for n in iface_nets:
                    cfg.zones[n] = iface_zone
            ctx, name, iface_zone, iface_nets = None, None, None, []
            if tok[0] == "interface":
                ctx = "iface"
            elif tok[:3] == ["ip", "access-list", "extended"]:
                ctx, name = "acl", tok[3]
                cfg.acls[name] = []
            elif tok[:3] == ["ip", "access-list", "standard"]:
                ctx, name = "std", tok[3]
                cfg.std_acls[name] = []
            elif tok[:2] == ["ipv6", "access-list"]:
                ctx, name = "acl", tok[2]
                cfg.acls[name] = []
            elif tok[:3] == ["class-map", "type", "inspect"]:
                ctx, name = "cm", tok[-1]
                cfg.class_maps[name] = []
            elif tok[:3] == ["policy-map", "type", "inspect"]:
                ctx, name = "pm", tok[3]
                cfg.policies[name] = []
            elif tok[:2] == ["zone-pair", "security"]:
                ctx, name = "zp", tok[2]
                src, dst = tok[tok.index("source") + 1], tok[tok.index("destination") + 1]
                cfg.zone_pairs[(src, dst)] = [name, None]
                zp_key = (src, dst)
            elif tok[:2] == ["line", "vty"]:
                ctx = "vty"
            continue
        if ctx == "iface":
            if tok[:2] == ["ip", "address"]:
                cfg.self_addrs.add(ipaddress.ip_address(tok[2]))
                iface_nets.append(ipaddress.ip_network(f"{tok[2]}/{tok[3]}", strict=False))
            elif tok[:2] == ["ipv6", "address"]:
                cfg.self_addrs.add(ipaddress.ip_address(tok[2].split("/")[0]))
                iface_nets.append(ipaddress.ip_network(tok[2], strict=False))
            elif tok[:2] == ["zone-member", "security"]:
                iface_zone = tok[2]
        elif ctx == "acl" and tok[0] in ("permit", "deny"):
            proto = tok[1]
            src, i = parse_addr(tok, 2)
            dst, i = parse_addr(tok, i)
            dport = int(tok[i + 1]) if i < len(tok) and tok[i] == "eq" else None
            cfg.acls[name].append(Ace(tok[0], proto, src, dst, dport, line.strip()))
        elif ctx == "std" and tok[0] in ("permit", "deny"):
            net, _ = parse_addr(tok, 1)
            cfg.std_acls[name].append((tok[0], net, line.strip()))
        elif ctx == "cm" and tok[:2] == ["match", "access-group"]:
            cfg.class_maps[name].append(tok[-1])
        elif ctx == "pm":
            if tok[:3] == ["class", "type", "inspect"]:
                cfg.policies[name].append([tok[3], None])
            elif tok == ["class", "class-default"]:
                cfg.policies[name].append(["class-default", None])
            elif tok[0] in ("inspect", "drop", "pass") and cfg.policies[name]:
                cfg.policies[name][-1][1] = tok[0]
        elif ctx == "zp" and tok[:2] == ["service-policy", "type"]:
            cfg.zone_pairs[zp_key][1] = tok[-1]
        elif ctx == "vty":
            if tok[:2] == ["access-class", tok[1]] and tok[0] == "access-class":
                cfg.vty_v4 = tok[1]
            elif tok[:2] == ["ipv6", "access-class"]:
                cfg.vty_v6 = tok[2]
    if ctx == "iface" and iface_zone:
        for n in iface_nets:
            cfg.zones[n] = iface_zone
    return cfg


def zone_of(cfg: Config, ip) -> str | None:
    for net, zone in cfg.zones.items():
        if ip.version == net.version and ip in net:
            return zone
    return None


def ace_matches(a: Ace, proto: str, src, dst, dport) -> bool:
    if a.proto not in ("ip", "ipv6") and a.proto != proto:
        return False
    if a.src is not None and (src.version != a.src.version or src not in a.src):
        return False
    if a.dst is not None and (dst.version != a.dst.version or dst not in a.dst):
        return False
    if a.dport is not None and a.dport != dport:
        return False
    return True


def acl_permits(cfg: Config, name: str, proto, src, dst, dport):
    for a in cfg.acls[name]:
        if ace_matches(a, proto, src, dst, dport):
            return a.action == "permit", a.text
    return False, "implicit deny"


def evaluate(cfg: Config, proto: str, src: str, dst: str, dport: int | None, reply: bool = False):
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if reply:
        ok, why = evaluate(cfg, proto, dst, src, dport)
        return ok, f"stateful return of inspected session ({why})" if ok else f"no inspected session: {why}"
    if d in cfg.self_addrs:
        acl = cfg.vty_v4 if d.version == 4 else cfg.vty_v6
        if proto != "tcp" or dport != 22:
            return False, "self zone: only SSH is offered on the router"
        if d.version == 4:
            for action, net, text in cfg.std_acls[acl]:
                if net is None or s in net:
                    return action == "permit", f"vty access-class {acl}: {text}"
            return False, f"vty access-class {acl}: implicit deny"
        ok, why = acl_permits(cfg, acl, proto, s, d, dport)
        return ok, f"vty ipv6 access-class {acl}: {why}"
    zs, zd = zone_of(cfg, s), zone_of(cfg, d)
    if zs is None or zd is None:
        return False, "unknown zone"
    if zs == zd:
        return True, f"intra-zone {zs} (not filtered)"
    zp = cfg.zone_pairs.get((zs, zd))
    if zp is None:
        return False, f"no zone-pair {zs}->{zd} (implicit deny)"
    zp_name, policy = zp
    for cls, action in cfg.policies[policy]:
        if cls == "class-default":
            return action != "drop", f"{zp_name}/{policy} class-default {action}"
        for acl in cfg.class_maps[cls]:
            if ipaddress.ip_address(src).version != (6 if acl.startswith("ACL6") else 4):
                continue
            ok, why = acl_permits(cfg, acl, proto, s, d, dport)
            if ok:
                return action in ("inspect", "pass"), f"{zp_name}/{cls} {action}: {why}"
    return False, f"{zp_name}: no class matched"


# (id, purpose, proto, src, dst, dport, reply, expected)
TESTS = [
    ("T01", "C1 RTU S1 uplink telemetry", "udp", "10.0.1.11", "10.0.2.10", 5001, False, True),
    ("T02", "C1 RTU F4 uplink telemetry (IPv6)", "udp", "fd00:ec0:1::34", "fd00:ec0:2::10", 5001, False, True),
    ("T03", "RTU -> gateway downlink port (reflection)", "udp", "10.0.1.11", "10.0.2.10", 5002, False, False),
    ("T04", "RTU -> gateway REST port", "tcp", "10.0.1.12", "10.0.2.10", 8443, False, False),
    ("T05", "RTU -> PostgreSQL (lateral movement)", "tcp", "10.0.1.21", "10.0.3.20", 5432, False, False),
    ("T06", "RTU -> PostgreSQL (IPv6)", "tcp", "fd00:ec0:1::21", "fd00:ec0:3::20", 5432, False, False),
    ("T07", "RTU -> NOC web", "tcp", "10.0.1.31", "10.0.3.30", 443, False, False),
    ("T08", "C2 gateway downlink command to B1", "udp", "10.0.2.10", "10.0.1.21", 5002, False, True),
    ("T09", "C2 gateway downlink command to F2 (IPv6)", "udp", "fd00:ec0:2::10", "fd00:ec0:1::32", 5002, False, True),
    ("T10", "C2 RTU B1 ACK back to gateway", "udp", "10.0.1.21", "10.0.2.10", 5002, True, True),
    ("T11", "gateway -> RTU SSH", "tcp", "10.0.2.10", "10.0.1.11", 22, False, False),
    ("T12", "other DMZ host -> RTU downlink port", "udp", "10.0.2.99", "10.0.1.11", 5002, False, False),
    ("T13", "C3 gateway JDBC -> PostgreSQL 16", "tcp", "10.0.2.10", "10.0.3.20", 5432, False, True),
    ("T14", "C3 gateway JDBC -> PostgreSQL 16 (IPv6)", "tcp", "fd00:ec0:2::10", "fd00:ec0:3::20", 5432, False, True),
    ("T15", "gateway -> SQL Server 1433 (v1 legacy port)", "tcp", "10.0.2.10", "10.0.3.20", 1433, False, False),
    ("T16", "gateway -> NOC host SSH", "tcp", "10.0.2.10", "10.0.3.30", 22, False, False),
    ("T17", "C4 NOC -> gateway REST/SSE", "tcp", "10.0.3.30", "10.0.2.10", 8443, False, True),
    ("T18", "C4 operator workstation -> gateway (IPv6)", "tcp", "fd00:ec0:3::77", "fd00:ec0:2::10", 8443, False, True),
    ("T19", "IT -> gateway UDP ingest (spoofed telemetry)", "udp", "10.0.3.30", "10.0.2.10", 5001, False, False),
    ("T20", "PostgreSQL -> gateway SSH", "tcp", "10.0.3.20", "10.0.2.10", 22, False, False),
    ("T21", "NOC -> RTU direct command (bypass DMZ)", "udp", "10.0.3.30", "10.0.1.11", 5002, False, False),
    ("T22", "NOC -> RTU direct command (IPv6)", "udp", "fd00:ec0:3::30", "fd00:ec0:1::11", 5002, False, False),
    ("T23", "PostgreSQL -> RTU ICMP probe", "icmp", "10.0.3.20", "10.0.1.11", None, False, False),
    ("T24", "M1 NOC -> firewall SSH", "tcp", "10.0.3.30", "10.0.3.1", 22, False, True),
    ("T25", "operator workstation -> firewall SSH", "tcp", "10.0.3.77", "10.0.3.1", 22, False, False),
    ("T26", "RTU -> firewall SSH", "tcp", "10.0.1.11", "10.0.1.1", 22, False, False),
    ("T27", "M1 NOC -> firewall SSH (IPv6)", "tcp", "fd00:ec0:3::30", "fd00:ec0:3::1", 22, False, True),
    ("T28", "RTU <-> RTU inside ZONE_OT", "udp", "10.0.1.11", "10.0.1.12", 5002, False, True),
]


def render(rows) -> str:
    out = [
        "# Course 3 - IEC 62443 conduit verification matrix",
        "",
        "Generated by `python tools/verify_acl_matrix.py --write` from [`cisco_ios_acls.cfg`](cisco_ios_acls.cfg).",
        "The script parses the running-config text and replays every flow below through the same",
        "zone-pair, class-map, ACL first-match and stateful-return logic that IOS ZBFW applies, so this table",
        "cannot drift from the configuration without the check failing.",
        "",
        "| Zone | VLAN | IPv4 | IPv6 ULA | IEC 62443 SL (design target, not certified) |",
        "|---|---|---|---|---|",
        "| ZONE_OT | 10 | 10.0.1.0/24 | fd00:ec0:1::/64 | SL-T 3 |",
        "| ZONE_DMZ | 20 | 10.0.2.0/24 | fd00:ec0:2::/64 | SL-T 3 |",
        "| ZONE_IT | 30 | 10.0.3.0/24 | fd00:ec0:3::/64 | SL-T 2 |",
        "",
        "Conduits: **C1** OT to DMZ UDP 5001 (policed 2 Mbit/s), **C2** DMZ to OT UDP 5002, **C3** DMZ to IT TCP 5432,",
        "**C4** IT to DMZ TCP 8443, **M1** SSH to the firewall from the NOC host only. No OT/IT zone-pair exists.",
        "",
        "| # | Flow | Proto/port | Source | Destination | Expected | Result | Decided by |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for (tid, purpose, proto, src, dst, dport, reply, exp), (ok, why) in rows:
        port = f"{proto.upper()}/{dport}" if dport is not None else proto.upper()
        e = "ALLOW" if exp else "DENY"
        r = "ALLOW" if ok else "DENY"
        mark = "pass" if ok == exp else "**FAIL**"
        out.append(f"| {tid} | {purpose}{' (reply)' if reply else ''} | {port} | `{src}` | `{dst}` | {e} | {r} ({mark}) | {why.replace('|', '/')} |")
    passed = sum(1 for t, (ok, _) in rows if ok == t[7])
    out += [
        "",
        f"**{passed}/{len(rows)} flows behave as specified.**",
        "",
        "## Live packet probes (CI, v2.1)",
        "",
        "`tools/acl_netns_probe.py` compiles this same running-config into a stateful nftables firewall (one",
        "interface set per zone, one chain per zone-pair, one chain per ACL with IOS first-match semantics,",
        "`ct state established` as the inspect return path, vty access-classes on the input hook), builds a",
        "router network namespace plus one namespace per test address, and sends a real UDP datagram, TCP",
        "SYN or ICMP echo for each of the 28 flows above (T10 is a genuine reply on an inspected UDP session).",
        "A flow passes only when the live packet result, the expected column and this model all agree. The",
        "GitHub Actions job `acl-netns-probe` runs it on every push:",
        "",
        "```bash",
        "sudo python3 tools/acl_netns_probe.py --json acl_probe.json --markdown acl_probe.md",
        "python3 tools/acl_netns_probe.py --emit       # print the compiled nftables ruleset",
        "```",
        "",
        "## Live checks on the router (Packet Tracer / CML / physical ISR)",
        "",
        "```text",
        "show zone security",
        "show zone-pair security",
        "show policy-map type inspect zone-pair ZP-OT-DMZ sessions",
        "show policy-map type inspect zone-pair ZP-DMZ-IT",
        "show ip access-lists ACL-DMZ-TO-IT",
        "show ipv6 access-list ACL6-OT-TO-DMZ",
        "show logging | include DROP",
        "```",
        "",
        "## Live checks from hosts",
        "",
        "```bash",
        "# from an RTU (10.0.1.11): C1 allowed, lateral movement to the DB dropped",
        "printf 'probe' | nc -u -w1 10.0.2.10 5001          # counted by the gateway as a CRC/FEC reject",
        "nc -vz -w2 10.0.3.20 5432                           # times out: no ZONE_OT->ZONE_IT zone-pair",
        "# from the gateway (10.0.2.10)",
        "nc -vz -w2 10.0.3.20 5432                           # succeeds (C3)",
        "nc -vz -w2 10.0.3.20 1433                           # times out (legacy T-SQL port closed)",
        "# from the NOC (10.0.3.30)",
        "curl -s http://10.0.2.10:8443/api/health            # succeeds (C4)",
        "printf 'x' | nc -u -w1 10.0.1.11 5002               # dropped: IT can never command an RTU directly",
        "```",
        "",
        "In the Docker lab (`docker-compose.yml`) the same rules are reproduced structurally: `ot_net` and",
        "`dmz_net` are `internal: true` bridges, the RTU container is only attached to `ot_net`, PostgreSQL only",
        "to `it_net`, and the gateway is the only container attached to all three, so there is no network path",
        "from OT to IT that does not terminate in the gateway's authenticated pipeline.",
        "",
    ]
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="regenerate verification_matrix.md")
    args = ap.parse_args()
    cfg = parse(CFG.read_text(encoding="utf-8"))
    assert len(cfg.zones) == 6, f"expected 3 zones x 2 address families, got {cfg.zones}"
    assert ("ZONE_OT", "ZONE_IT") not in cfg.zone_pairs and ("ZONE_IT", "ZONE_OT") not in cfg.zone_pairs
    rows = [(t, evaluate(cfg, t[2], t[3], t[4], t[5], t[6])) for t in TESTS]
    fails = 0
    for (tid, purpose, *_rest, exp), (ok, why) in rows:
        status = "PASS" if ok == exp else "FAIL"
        fails += status == "FAIL"
        print(f"  [{status}] {tid} {'ALLOW' if ok else 'DENY ':5} {purpose:48s} {why}")
    if args.write:
        MATRIX.write_text(render(rows), encoding="utf-8", newline="\n")
        print(f"wrote {MATRIX.relative_to(ROOT)}")
    print(f"{len(rows) - fails}/{len(rows)} conduit flows match the IEC 62443 matrix")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
