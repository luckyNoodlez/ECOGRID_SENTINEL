#!/usr/bin/env python3
"""
EcoGrid Sentinel v2.1 - static type check of the NOC's classic scripts (roadmap #14).

Runs the TypeScript compiler in `checkJs` / `noEmit` mode over 6_noc-web/js/*.js plus the ambient declarations in
6_noc-web/types/ecogrid-globals.d.ts (the window.* APIs the pages share), so a typo in a cross-file call, a wrong
DOM element type or a JSDoc contract that the code breaks fails the build instead of a page at runtime.

Then it proves the gate is live: three deliberate mutations are written into a scratch copy and each must be
reported (a misspelled Digital Twin API, a string passed where crc32() documents a Uint8Array, and a property
that no HTMLMeterElement has).

Compiler lookup (first hit wins): --typescript PATH, $TYPESCRIPT_JS, `npm root -g`/typescript, then the copy that
ships inside Visual Studio Code (run through its Electron binary with ELECTRON_RUN_AS_NODE=1).
Exit 0 = clean and every mutation caught; 1 = type errors or a missed mutation; 2 = no TypeScript found (SKIP).
"""
import argparse
import glob
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB = ROOT / "6_noc-web"
RUNNER = ROOT / "tools" / "tscheck.cjs"

MUTATIONS = [
    ("misspelled Digital Twin API", "js/app.js", "DT.ceilingFor(", "DT.ceilngFor("),
    ("crc32() given a string", "js/codec-twin.js", "  function crc32(b, off, len) {",
     "  function crc32(b, off, len) {\n    if (off === -1) crc32(\"not bytes\");"),
    ("unknown HTMLMeterElement property", "js/app.js", "sm.value = Math.max(0, t.solarKw);", "sm.valu = Math.max(0, t.solarKw);"),
]


def find_typescript(explicit):
    cands = [explicit, os.environ.get("TYPESCRIPT_JS")]
    npm = shutil.which("npm")
    if npm:
        try:
            root = subprocess.run([npm, "root", "-g"], capture_output=True, text=True, timeout=60).stdout.strip()
            cands.append(os.path.join(root, "typescript", "lib", "typescript.js"))
        except (OSError, subprocess.SubprocessError):
            pass
    cands.append(str(ROOT / "node_modules" / "typescript" / "lib" / "typescript.js"))
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def find_node():
    """(argv prefix, extra env) able to run a CommonJS script."""
    node = shutil.which("node")
    if node:
        return [node], {}
    pats = []
    if sys.platform == "win32":
        la = os.environ.get("LOCALAPPDATA", "")
        pats += [os.path.join(la, "Programs", "Microsoft VS Code", "Code.exe"),
                 os.path.join(os.environ.get("ProgramFiles", ""), "Microsoft VS Code", "Code.exe")]
    elif sys.platform == "darwin":
        pats += ["/Applications/Visual Studio Code.app/Contents/MacOS/Electron"]
    else:
        pats += ["/usr/share/code/code", "/usr/lib/code/code"]
    for p in pats:
        if os.path.isfile(p):
            return [p], {"ELECTRON_RUN_AS_NODE": "1"}
    return None, None


def vscode_typescript():
    roots = []
    if sys.platform == "win32":
        roots += [os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Microsoft VS Code"),
                  os.path.join(os.environ.get("ProgramFiles", ""), "Microsoft VS Code")]
    elif sys.platform == "darwin":
        roots += ["/Applications/Visual Studio Code.app/Contents/Resources"]
    else:
        roots += ["/usr/share/code/resources", "/usr/lib/code/resources"]
    for r in roots:
        hits = glob.glob(os.path.join(r, "**", "extensions", "node_modules", "typescript", "lib", "typescript.js"), recursive=True)
        if hits:
            return sorted(hits)[-1]
    return None


def run(node, env, ts, tsconfig):
    e = dict(os.environ, **env)
    p = subprocess.run(node + [str(RUNNER), ts, str(tsconfig)], capture_output=True, text=True, env=e, timeout=600)
    return p.returncode, (p.stdout + p.stderr).strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--typescript", help="path to typescript/lib/typescript.js")
    ap.add_argument("--no-mutations", action="store_true", help="skip the mutation self-check")
    a = ap.parse_args()

    node, env = find_node()
    ts = find_typescript(a.typescript) or vscode_typescript()
    if not node or not ts:
        print("SKIP: no node/Electron runtime or TypeScript compiler found (CI installs typescript with npm)")
        return 2

    rc, out = run(node, env, ts, WEB / "tsconfig.json")
    print(out)
    ok = rc == 0
    print(("PASS" if ok else "FAIL") + "  tsc --noEmit --checkJs over 6_noc-web (0 diagnostics required)")

    if not a.no_mutations:
        for name, rel, old, new in MUTATIONS:
            tmp = pathlib.Path(tempfile.mkdtemp(prefix="eg_tsmut_"))
            try:
                shutil.copytree(WEB / "js", tmp / "js")
                shutil.copytree(WEB / "types", tmp / "types")
                shutil.copy(WEB / "tsconfig.json", tmp / "tsconfig.json")
                f = tmp / rel
                src = f.read_text(encoding="utf-8")
                assert src.count(old) >= 1, f"mutation anchor missing: {old}"
                src = src.replace(old, new, 1)
                f.write_text(src, encoding="utf-8")
                mrc, mout = run(node, env, ts, tmp / "tsconfig.json")
                caught = mrc != 0 and "diagnostics" in mout and " 0 diagnostics" not in mout
                ok &= caught
                first = next((ln for ln in mout.splitlines() if " TS" in ln), mout.splitlines()[-1] if mout else "")
                print(("PASS" if caught else "FAIL") + f"  mutation caught: {name}" + (f"  [{first.strip()}]" if caught else ""))
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
    print("JS type check: " + ("ALL PASS" if ok else "FAILED") + f"  (typescript.js = {ts})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
