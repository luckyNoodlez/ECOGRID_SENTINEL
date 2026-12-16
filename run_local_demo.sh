#!/usr/bin/env bash
# EcoGrid Sentinel v2.1 - one-command build + regression run for Linux, macOS and WSL (roadmap #16).
# The Windows equivalent is run_local_demo.ps1; both drive the same checks. This wrapper only finds a
# Python 3.9+ interpreter and hands over to tools/run_all_tests.py, which builds and tests every course:
#   SSOT/XSD/XPath, ACL matrix (+ nftables probes as root), C++ RTU, Java gateway, PostgreSQL 01-04,
#   tsc --checkJs, headless WCAG/keyboard checks, and the live RTU -> gateway -> PostgreSQL chain.
#
#   ./run_local_demo.sh                  everything whose tools are installed (missing ones are SKIP)
#   ./run_local_demo.sh --quick          no live chain, no browser
#   ./run_local_demo.sh --only cpp,java  selected suites; see --help
#
# Useful environment: PGHOST / PGPORT / PGUSER / PGPASSWORD (scratch database is created and dropped),
# CHROME_PATH (headless browser), AXE_JS (axe.min.js 4.x), TYPESCRIPT_JS, JAVA_HOME.
set -euo pipefail
cd "$(dirname "$0")"
for py in python3 python; do
    if command -v "$py" >/dev/null 2>&1 && "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
        exec "$py" -u tools/run_all_tests.py "$@"
    fi
done
echo "run_local_demo.sh: Python 3.9+ is required (apt install python3 / brew install python)" >&2
exit 2
