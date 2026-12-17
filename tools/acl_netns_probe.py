#!/usr/bin/env python3
"""EcoGrid Sentinel v2.1 - live packet probes of the 28-flow IEC 62443 conduit matrix (Course 3).

verify_acl_matrix.py replays every flow through a model of IOS zone-based firewall semantics. This tool
goes one step further and sends real packets through a real stateful firewall built from the same
running-config:

  1. parse 3_network-cisco/cisco_ios_acls.cfg with verify_acl_matrix.parse();
  2. compile it to an nftables ruleset (--emit prints it):
       * one interface set per security zone; intra-zone traffic accepted (ZBFW does not filter it);
       * forward policy drop; `ct state established,related accept` = the inspect engine's return path;
       * one chain per zone-pair walking its class-maps in order; each ACL becomes a chain whose ACEs
         keep IOS first-match semantics (permit -> class matched, deny -> class not matched);
         class-default drop -> drop; inter-zone traffic with no zone-pair -> forward policy drop;
       * input (self zone): SSH only, filtered by the vty access-class / ipv6 access-class ACLs;
  3. build a router namespace plus one namespace per test address (veth point-to-point links,
     IPv4 /32 and IPv6 /128 host routes, so every packet, even RTU to RTU, crosses the firewall);
  4. for each of the 28 flows open a real listener in the destination namespace (UDP, TCP, ICMP echo,
     SSH port on the router itself; T10 is a genuine reply on an inspected UDP session) and record
     whether the packet arrived;
  5. compare with the expected column AND with the model's verdict; exit 1 on any difference;
  6. negative tests (the probe must be able to fail): load deliberately broken rulesets into the same
     router and require that the probe catches each one - N1 inserts an overly broad OT -> IT permit
     (T05 must turn into a live ALLOW), N2 deletes the stateful return path (T10's reply must be dropped).
     A sabotage the probe does not notice is a failure; the clean ruleset is reloaded and re-probed after.

Needs Linux, root, iproute2, nftables and python3 (GitHub-hosted ubuntu runners have all of them):

    sudo python3 tools/acl_netns_probe.py --json probe.json --markdown probe.md
    python3 tools/acl_netns_probe.py --emit            # just print the compiled nftables ruleset
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_acl_matrix as model  # noqa: E402

ROUTER = "eg-fw"
PREFIX = "eg-h"


# ------------------------------------------------------------------------------------------ compiler
def nft_addr(net, v6: bool, side: str) -> str:
    if net is None:
        return ""
    fam = "ip6" if v6 else "ip"
    return f"{fam} {side}addr {net.with_prefixlen if net.num_addresses > 1 else net.network_address} "


def ace_match(ace: model.Ace, v6: bool) -> str:
    parts = ["meta nfproto ipv6 " if v6 else "meta nfproto ipv4 "]
    if ace.proto in ("udp", "tcp"):
        parts.append(f"meta l4proto {ace.proto} ")
    elif ace.proto == "icmp":
        parts.append("meta l4proto icmp ")
    parts.append(nft_addr(ace.src, v6, "s"))
    parts.append(nft_addr(ace.dst, v6, "d"))
    if ace.dport is not None:
        parts.append(f"th dport {ace.dport} ")
    return "".join(parts)


def compile_nft(cfg: model.Config, zone_ifaces: dict[str, list[str]]) -> str:
    out = ["table inet ecogrid_zbfw {"]
    for zone, ifs in sorted(zone_ifaces.items()):
        elems = ", ".join(f'"{i}"' for i in ifs) if ifs else ""
        out.append(f"  set {zone.lower()} {{ type ifname; " + (f"elements = {{ {elems} }}; " if elems else "") + "}")
    # one chain per ACL: permit -> verdict of the class (accept), deny -> return (class not matched)
    for name, aces in cfg.acls.items():
        v6 = name.startswith("ACL6")
        out.append(f"  chain acl_{name.replace('-', '_')} {{")
        for a in aces:
            verdict = "accept" if a.action == "permit" else "return"
            out.append(f"    {ace_match(a, v6)}{verdict}   # {a.text}")
        out.append("    return   # implicit deny: class not matched")
        out.append("  }")
    for (zs, zd), (zp_name, policy) in cfg.zone_pairs.items():
        out.append(f"  chain zp_{zp_name.replace('-', '_')} {{   # {zs} -> {zd}, {policy}")
        for cls, action in cfg.policies[policy]:
            if cls == "class-default":
                out.append(f"    {'drop' if action == 'drop' else 'accept'}   # class-default {action}")
                continue
            if action not in ("inspect", "pass"):
                continue
            for acl in cfg.class_maps[cls]:
                out.append(f"    jump acl_{acl.replace('-', '_')}   # {cls} {action}")
        out.append("    drop")
        out.append("  }")
    out.append("  chain forward {")
    out.append("    type filter hook forward priority filter; policy drop;")
    out.append("    ct state established,related accept   # inspect: stateful return path")
    out.append("    ct state invalid drop")
    for zone in sorted(zone_ifaces):
        z = zone.lower()
        out.append(f"    iifname @{z} oifname @{z} accept   # intra-zone {zone} is not filtered")
    for (zs, zd), (zp_name, _policy) in cfg.zone_pairs.items():
        out.append(f"    iifname @{zs.lower()} oifname @{zd.lower()} jump zp_{zp_name.replace('-', '_')}")
    out.append("  }")
    out.append("  chain input {   # self zone: SSH only, vty access-class")
    out.append("    type filter hook input priority filter; policy drop;")
    out.append("    ct state established,related accept")
    out.append('    iifname "lo" accept')
    out.append("    meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept")
    if cfg.vty_v4:
        for action, net, text in cfg.std_acls[cfg.vty_v4]:
            match = "meta nfproto ipv4 tcp dport 22 " + (f"ip saddr {net.with_prefixlen} " if net is not None else "")
            out.append(f"    {match}{'accept' if action == 'permit' else 'drop'}   # {text}")
    if cfg.vty_v6:
        out.append(f"    meta nfproto ipv6 tcp dport 22 jump acl_{cfg.vty_v6.replace('-', '_')}")
    out.append("  }")
    out.append("}")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------------------------------ topology
def sh(*args, check=True, ns=None, capture=False, timeout=20):
    cmd = (["ip", "netns", "exec", ns] if ns else []) + list(args)
    r = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise SystemExit(f"command failed ({r.returncode}): {' '.join(cmd)}\n{r.stderr}")
    return r.stdout if capture else r.returncode


class Lab:
    def __init__(self, cfg: model.Config):
        self.cfg = cfg
        self.hosts: dict[str, str] = {}          # address -> namespace
        self.zone_ifaces: dict[str, list[str]] = {}
        self.router_addr: dict[tuple[str, int], str] = {}   # (zone, version) -> router address
        for net, zone in cfg.zones.items():
            for a in cfg.self_addrs:
                if a.version == net.version and a in net:
                    self.router_addr[(zone, a.version)] = str(a)
            self.zone_ifaces.setdefault(zone, [])

    def teardown(self):
        out = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            name = line.split()[0] if line.strip() else ""
            if name == ROUTER or name.startswith(PREFIX):
                subprocess.run(["ip", "netns", "del", name], check=False)

    def build(self, addresses: list[str]):
        self.teardown()
        sh("ip", "netns", "add", ROUTER)
        self.no_dad(ROUTER)
        sh("ip", "link", "set", "lo", "up", ns=ROUTER)
        sh("sysctl", "-qw", "net.ipv4.ip_forward=1", ns=ROUTER)
        sh("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1", ns=ROUTER)
        for i, addr in enumerate(sorted(set(addresses), key=lambda a: (":" in a, a))):
            ip = ipaddress.ip_address(addr)
            zone = model.zone_of(self.cfg, ip)
            if zone is None:
                raise SystemExit(f"{addr} is in no zone")
            ns, rif = f"{PREFIX}{i}", f"z{i}"
            sh("ip", "netns", "add", ns)
            self.no_dad(ns)
            sh("ip", "link", "add", rif, "netns", ROUTER, "type", "veth", "peer", "name", "eth0", "netns", ns)
            for n, dev in ((ns, "eth0"), (ns, "lo"), (ROUTER, rif)):
                sh("ip", "link", "set", dev, "up", ns=n)
            gw = self.router_addr[(zone, ip.version)]
            if ip.version == 4:
                sh("ip", "addr", "add", f"{gw}/32", "dev", rif, ns=ROUTER)
                sh("ip", "route", "add", f"{addr}/32", "dev", rif, ns=ROUTER)
                sh("ip", "addr", "add", f"{addr}/32", "dev", "eth0", ns=ns)
                sh("ip", "route", "add", f"{gw}/32", "dev", "eth0", ns=ns)
                sh("ip", "route", "add", "default", "via", gw, "dev", "eth0", ns=ns)
            else:
                sh("ip", "-6", "addr", "add", f"{gw}/128", "dev", rif, "nodad", ns=ROUTER)
                sh("ip", "-6", "route", "add", f"{addr}/128", "dev", rif, ns=ROUTER)
                sh("ip", "-6", "addr", "add", f"{addr}/128", "dev", "eth0", "nodad", ns=ns)
                sh("ip", "-6", "route", "add", f"{gw}/128", "dev", "eth0", ns=ns)
                sh("ip", "-6", "route", "add", "default", "via", gw, "dev", "eth0", ns=ns)
            self.hosts[addr] = ns
            self.zone_ifaces[zone].append(rif)
        self.wait_ipv6_ready()
        ruleset = compile_nft(self.cfg, self.zone_ifaces)
        p = subprocess.run(["ip", "netns", "exec", ROUTER, "nft", "-f", "-"], input=ruleset, text=True, capture_output=True)
        if p.returncode != 0:
            raise SystemExit("nft rejected the compiled ruleset:\n" + p.stderr + "\n" + ruleset)
        return ruleset

    @staticmethod
    def no_dad(ns: str) -> None:
        # Neighbour discovery needs a usable fe80:: address on every veth; with DAD on, the links created last are
        # still "tentative" when the first IPv6 flow runs and its first packet is lost (seen in CI on T02).
        for key in ("all", "default"):
            sh("sysctl", "-qw", f"net.ipv6.conf.{key}.accept_dad=0", ns=ns, check=False)

    def wait_ipv6_ready(self, timeout: float = 5.0) -> None:
        names = [ROUTER] + list(self.hosts.values())
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not any(sh("ip", "-6", "addr", "show", "tentative", ns=n, capture=True, check=False).strip() for n in names):
                return
            time.sleep(0.1)
        raise SystemExit("IPv6 addresses still tentative after %.0f s" % timeout)

    def ns_of(self, addr: str) -> str:
        return ROUTER if ipaddress.ip_address(addr) in self.cfg.self_addrs else self.hosts[addr]


# ------------------------------------------------------------------------------------------ negative tests
FORWARD_INVALID = "    ct state invalid drop\n"
INSPECT_RETURN = "    ct state established,related accept   # inspect: stateful return path\n"
SABOTAGES = [
    # id, what was broken, flow that must expose it, ruleset transform
    ("N1", "overly broad permit RTU B1 -> PostgreSQL inserted ahead of the zone-pair rules", "T05",
     lambda rs: rs.replace(FORWARD_INVALID, FORWARD_INVALID
                           + "    ip saddr 10.0.1.21 ip daddr 10.0.3.20 accept   # SABOTAGE: any port to the database\n", 1)),
    ("N2", "stateful return path (inspect) deleted from the forward chain", "T10",
     lambda rs: rs.replace(INSPECT_RETURN, "", 1)),
]


def load_ruleset(ruleset: str) -> None:
    sh("nft", "flush", "ruleset", ns=ROUTER)
    p = subprocess.run(["ip", "netns", "exec", ROUTER, "nft", "-f", "-"], input=ruleset, text=True, capture_output=True)
    if p.returncode != 0:
        raise SystemExit("nft rejected the ruleset:\n" + p.stderr + "\n" + ruleset)


# ------------------------------------------------------------------------------------------ probes
HELPER = r"""
import socket, sys, time
mode, proto, a, port, t = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), float(sys.argv[5])
fam = socket.AF_INET6 if ':' in a else socket.AF_INET
if mode == 'listen':
    if proto == 'udp':
        s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((a, port)); s.settimeout(t)
        print('READY', flush=True)
        try:
            data, peer = s.recvfrom(256)
            s.sendto(b'ACK:' + data, peer)            # T10: genuine reply on the inspected session
            print('GOT', data.decode(), flush=True)
        except socket.timeout:
            print('NONE', flush=True)
    else:
        s = socket.socket(fam, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((a, port)); s.listen(4); s.settimeout(t)
        print('READY', flush=True)
        try:
            c, peer = s.accept(); print('GOT', peer[0], flush=True)
        except socket.timeout:
            print('NONE', flush=True)
else:
    src, token = sys.argv[6], sys.argv[7]
    if proto == 'udp':
        s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((src, 0)); s.settimeout(t)
        s.sendto(token.encode(), (a, port))
        try:
            data, _ = s.recvfrom(256); print('REPLY', data.decode(), flush=True)
        except socket.timeout:
            print('NOREPLY', flush=True)
    else:
        s = socket.socket(fam, socket.SOCK_STREAM); s.bind((src, 0)); s.settimeout(t)
        try:
            s.connect((a, port)); print('CONNECTED', flush=True)
        except OSError as e:
            print('FAILED', e, flush=True)
"""


def probe(lab: Lab, test) -> tuple[bool, str]:
    tid, _purpose, proto, src, dst, dport, reply, _expected = test
    timeout = 1.5
    if proto == "icmp":
        rc = sh("ping", "-c", "1", "-W", "1", "-I", src, dst, ns=lab.ns_of(src), check=False)
        return rc == 0, "echo reply received" if rc == 0 else "no echo reply"
    if reply:
        # the destination of the test opened the session: it sends first, the test source answers
        lst = subprocess.Popen(["ip", "netns", "exec", lab.ns_of(src), sys.executable, "-c", HELPER, "listen", proto, src,
                                str(dport), str(timeout + 1)], stdout=subprocess.PIPE, text=True)
        lst.stdout.readline()
        out = sh(sys.executable, "-c", HELPER, "send", proto, src, str(dport), str(timeout), dst, tid,
                 ns=lab.ns_of(dst), capture=True, check=False)
        lst.wait(timeout=5)
        ok = out.startswith("REPLY ACK:" + tid)
        return ok, "reply delivered on the inspected session" if ok else "reply dropped"
    lst = subprocess.Popen(["ip", "netns", "exec", lab.ns_of(dst), sys.executable, "-c", HELPER, "listen", proto,
                            "::" if ":" in dst else "0.0.0.0", str(dport), str(timeout + 0.5)],
                           stdout=subprocess.PIPE, text=True)
    lst.stdout.readline()
    sh(sys.executable, "-c", HELPER, "send", proto, dst, str(dport), str(timeout), src, tid,
       ns=lab.ns_of(src), capture=True, check=False)
    got = (lst.communicate(timeout=5)[0] or "").strip()
    ok = got.startswith("GOT")
    return ok, ("delivered" if ok else "not delivered") + f" ({proto}/{dport})"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--emit", action="store_true", help="print the compiled nftables ruleset and exit")
    ap.add_argument("--json", help="write the probe report here")
    ap.add_argument("--markdown", help="write a markdown table here")
    ap.add_argument("--keep", action="store_true", help="leave the namespaces up for inspection")
    args = ap.parse_args()
    cfg = model.parse(model.CFG.read_text(encoding="utf-8"))
    if args.emit:
        print(compile_nft(cfg, {z: [f"{z.lower()}_v{i}" for i in range(2)] for z in sorted(set(cfg.zones.values()))}))
        return 0
    if sys.platform != "linux" or os.geteuid() != 0:
        print("SKIP: live probes need Linux and root (network namespaces + nftables)")
        return 2
    for tool in ("ip", "nft", "ping"):
        if not shutil.which(tool):
            print(f"SKIP: {tool} not found")
            return 2
    addrs = []
    for t in model.TESTS:
        for a in (t[3], t[4]):
            if ipaddress.ip_address(a) not in cfg.self_addrs:
                addrs.append(a)
    lab = Lab(cfg)
    rows, negatives, fails = [], [], 0
    try:
        ruleset = lab.build(addrs)
        time.sleep(0.5)
        for t in model.TESTS:
            tid, purpose, proto, src, dst, dport, reply, expected = t
            want_model, why = model.evaluate(cfg, proto, src, dst, dport, reply)
            live, detail = probe(lab, t)
            ok = live == expected == want_model
            fails += 0 if ok else 1
            rows.append({"id": tid, "flow": purpose, "proto": proto, "port": dport, "src": src, "dst": dst,
                         "expected": "ALLOW" if expected else "DENY", "model": "ALLOW" if want_model else "DENY",
                         "live": "ALLOW" if live else "DENY", "detail": detail, "ok": ok})
            print(f"{'PASS' if ok else 'FAIL'}  {tid} {purpose:<46} expected {rows[-1]['expected']:<5} "
                  f"model {rows[-1]['model']:<5} live {rows[-1]['live']:<5} {detail}")
        by_id = {t[0]: t for t in model.TESTS}
        for nid, what, tid, transform in SABOTAGES:
            broken = transform(ruleset)
            if broken == ruleset:
                raise SystemExit(f"{nid}: sabotage did not change the ruleset (compiler output changed?)")
            load_ruleset(broken)
            live, detail = probe(lab, by_id[tid])
            caught = live != by_id[tid][7]
            load_ruleset(ruleset)
            live_after, _ = probe(lab, by_id[tid])
            restored = live_after == by_id[tid][7]
            ok = caught and restored
            fails += 0 if ok else 1
            negatives.append({"id": nid, "sabotage": what, "exposed_by": tid, "live_with_sabotage": "ALLOW" if live else "DENY",
                              "expected": "ALLOW" if by_id[tid][7] else "DENY", "caught": caught, "restored": restored, "ok": ok})
            print(f"{'PASS' if ok else 'FAIL'}  {nid} broken rule {'caught' if caught else 'NOT caught'} by {tid} "
                  f"(live {'ALLOW' if live else 'DENY'} vs expected {negatives[-1]['expected']}; {detail}): {what}"
                  f"{'' if restored else ' - clean ruleset did not restore the expected verdict'}")
    finally:
        if not args.keep:
            lab.teardown()
    flow_fails = sum(1 for r in rows if not r["ok"])
    print(f"{len(rows) - flow_fails}/{len(rows)} flows: live nftables probe == expected == ZBFW model")
    print(f"{sum(1 for n in negatives if n['ok'])}/{len(SABOTAGES)} negative tests: every deliberately broken rule fails verification")
    if args.json:
        Path(args.json).write_text(json.dumps({"rows": rows, "negative_tests": negatives, "ruleset": ruleset}, indent=2),
                                   encoding="utf-8")
    if args.markdown:
        md = ["| # | Flow | Proto/port | Source | Destination | Expected | Model | Live packet |", "|---|---|---|---|---|---|---|---|"]
        for r in rows:
            md.append(f"| {r['id']} | {r['flow']} | {r['proto'].upper()}{'/' + str(r['port']) if r['port'] else ''} | `{r['src']}` | "
                      f"`{r['dst']}` | {r['expected']} | {r['model']} | {r['live']}{'' if r['ok'] else ' **MISMATCH**'} |")
        md += ["", "| # | Deliberately broken rule | Exposed by | Live with sabotage | Expected | Caught |", "|---|---|---|---|---|---|"]
        for n in negatives:
            md.append(f"| {n['id']} | {n['sabotage']} | {n['exposed_by']} | {n['live_with_sabotage']} | {n['expected']} | "
                      f"{'yes' if n['caught'] else '**NO**'} |")
        Path(args.markdown).write_text("\n".join(md) + "\n", encoding="utf-8")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
