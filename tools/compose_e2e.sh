#!/usr/bin/env bash
# =====================================================================================================
# EcoGrid Sentinel v2.1 - live multi-zone Docker Compose end-to-end test (runs in CI on ubuntu-latest)
#
#   bash tools/compose_e2e.sh            # needs docker + docker compose v2, curl, jq, openssl
#
#   1. lab stack     : docker compose up --build --wait; RTU frames reach the gateway and PostgreSQL;
#                      NOC served by nginx on :8080; OT network has no route out
#   2. fail-fast     : production overlay refuses to render without secrets; the gateway exits 78 on a
#                      short token / demo key
#   3. production    : release RTU (no demo key bytes) + PKCS#12 TLS gateway; X-EcoGrid-Token 401/401/201;
#                      plain HTTP refused; telemetry flows with real random keys
# =====================================================================================================
set -euo pipefail
cd "$(dirname "$0")/.."

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); printf '  [PASS] %s\n' "$*"; }
bad()  { FAIL=$((FAIL + 1)); printf '  [FAIL] %s\n' "$*"; }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }

LAB=(docker compose -f docker-compose.yml)
PROD=(docker compose -f docker-compose.yml -f docker-compose.prod.yml)

cleanup() {
  "${PROD[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  "${LAB[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_frames() {   # $1 = URL, $2 = minimum accepted frames, $3.. = extra curl args
  local url=$1 min=$2 i n=0
  shift 2
  for i in $(seq 1 60); do
    n=$(curl -fsS "$@" "$url" 2>/dev/null | jq -r '.pipeline.accepted // 0' 2>/dev/null || echo 0)
    [ "${n:-0}" -ge "$min" ] && { echo "$n"; return 0; }
    sleep 2
  done
  echo "${n:-0}"
  return 1
}

# ----------------------------------------------------------------------------------------- 1. lab stack
echo "== 1/3 lab stack (demo keys, plain HTTP)"
"${LAB[@]}" up --build -d --wait --wait-timeout 300
n=$(wait_frames http://localhost:8443/api/state 100) || true
check "lab: >= 100 RTU frames authenticated by the gateway (got $n)" test "${n:-0}" -ge 100
check "lab: /api/health UP, plain HTTP, mode lab" \
  bash -c "curl -fsS http://localhost:8443/api/health | jq -e '.status==\"UP\" and .tls==false and .mode==\"lab\"' >/dev/null"
check "lab: NOC pages served by nginx in ZONE_IT (:8080)" bash -c "curl -fsS http://localhost:8080/index.html | grep -q EcoGrid"
rows=$("${LAB[@]}" exec -T db psql -U ecogrid -d ecogrid -tAc "select count(*) from telemetry_readings" | tr -d '[:space:]')
check "lab: telemetry persisted in PostgreSQL 16 ($rows rows)" test "${rows:-0}" -gt 0
check "lab: ZONE_OT is internal (RTU container cannot reach the internet)" \
  bash -c "! ${LAB[*]} exec -T rtu sh -c 'wget -q -T 3 -O /dev/null http://1.1.1.1' 2>/dev/null"
"${LAB[@]}" down -v --remove-orphans >/dev/null

# ----------------------------------------------------------------------------------------- 2. fail-fast
echo "== 2/3 production fail-fast"
for v in ECOGRID_API_TOKEN ECOGRID_UPLINK_KEY_HEX ECOGRID_DOWNLINK_KEY_HEX ECOGRID_TLS_PASSWORD ECOGRID_DB_PASSWORD; do unset "$v"; done
check "prod overlay: compose refuses to render without secrets" bash -c "! ${PROD[*]} config >/dev/null 2>&1"

mkdir -p secrets
export ECOGRID_TLS_PASSWORD
ECOGRID_TLS_PASSWORD=$(openssl rand -hex 16)
rm -f secrets/noc-tls.p12 secrets/noc-ca.pem
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/secrets:/out" eclipse-temurin:17-jre keytool -genkeypair -alias noc \
  -keyalg EC -groupname secp256r1 -validity 7 -storetype PKCS12 -keystore /out/noc-tls.p12 \
  -storepass "$ECOGRID_TLS_PASSWORD" -dname "CN=localhost,O=EcoGrid Sentinel CI" -ext "SAN=dns:localhost,ip:127.0.0.1" >/dev/null
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/secrets:/out" eclipse-temurin:17-jre keytool -exportcert -rfc -alias noc \
  -keystore /out/noc-tls.p12 -storepass "$ECOGRID_TLS_PASSWORD" -file /out/noc-ca.pem >/dev/null
chmod 644 secrets/noc-tls.p12

export ECOGRID_DB_PASSWORD ECOGRID_API_TOKEN ECOGRID_UPLINK_KEY_HEX ECOGRID_DOWNLINK_KEY_HEX
ECOGRID_DB_PASSWORD=$(openssl rand -hex 16)
ECOGRID_UPLINK_KEY_HEX=$(openssl rand -hex 32)
ECOGRID_DOWNLINK_KEY_HEX=$(openssl rand -hex 32)
ECOGRID_API_TOKEN="short"
"${PROD[@]}" build gateway rtu >/dev/null
set +e
"${PROD[@]}" run --rm --no-deps gateway --udp-port 5001 >/tmp/gw-short.log 2>&1
rc=$?
set -e
check "prod gateway with a short token exits 78 (EX_CONFIG) [rc=$rc]" bash -c "[ $rc -eq 78 ] && grep -q 'at least 24' /tmp/gw-short.log"
ECOGRID_API_TOKEN=$(openssl rand -hex 24)
DEMO_HEX=$(printf 'EcoGrid-Sentinel-v2-UPLINK-DEMO!' | od -An -tx1 | tr -d ' \n')
set +e
"${PROD[@]}" run --rm --no-deps -e ECOGRID_UPLINK_KEY_HEX="$DEMO_HEX" gateway >/tmp/gw-demo.log 2>&1
rc=$?
set -e
check "prod gateway with the published demo key exits 78 [rc=$rc]" bash -c "[ $rc -eq 78 ] && grep -q 'published demo key' /tmp/gw-demo.log"
check "release RTU image carries no demo key bytes" \
  bash -c "! docker run --rm --entrypoint sh ecogrid/rtu:2.1-release -c 'grep -q LINK-DEMO /usr/local/bin/sector_sim'"
set +e
docker run --rm -e ECOGRID_MODE=production ecogrid/rtu:2.1-release --duration 1 >/tmp/rtu-nokey.log 2>&1
rc=$?
set -e
check "release RTU without keys refuses to start [rc=$rc]" bash -c "[ $rc -ne 0 ] && grep -q 'required' /tmp/rtu-nokey.log"

# ----------------------------------------------------------------------------------------- 3. production stack
echo "== 3/3 production stack (release RTU, PKCS#12 TLS, API token)"
"${PROD[@]}" up --build -d --wait --wait-timeout 300
CA=(--cacert secrets/noc-ca.pem)
n=$(wait_frames https://localhost:8443/api/state 100 "${CA[@]}") || true
check "prod: >= 100 frames authenticated with random keys over the release RTU (got $n)" test "${n:-0}" -ge 100
check "prod: HTTPS /api/health verified against the PKCS#12 certificate, mode production" \
  bash -c "curl -fsS ${CA[*]} https://localhost:8443/api/health | jq -e '.tls==true and .mode==\"production\" and .tokenRequired==true' >/dev/null"
code() { curl -s -o /dev/null -w '%{http_code}' "${CA[@]}" -H 'Content-Type: application/json' "$@"; }
BODY='{"node":"S2","requester_id":"UOB-2024-12345","email":"ci.user@uobabylon.edu.iq","start_date":"'$(date -d '+5 days' +%F)'","duration":1,"threshold":40,"priority":"normal","channels":["dashboard"]}'
check "prod: POST /api/reserve without X-EcoGrid-Token -> 401" test "$(code -d "$BODY" https://localhost:8443/api/reserve)" = 401
check "prod: POST /api/reserve with a wrong token -> 401" test "$(code -H "X-EcoGrid-Token: nope" -d "$BODY" https://localhost:8443/api/reserve)" = 401
check "prod: POST /api/reserve with the right token -> 201" \
  test "$(code -H "X-EcoGrid-Token: $ECOGRID_API_TOKEN" -d "$BODY" https://localhost:8443/api/reserve)" = 201
check "prod: plain HTTP to :8443 refused" bash -c "! curl -fsS -m 5 http://localhost:8443/api/health >/dev/null 2>&1"
check "prod: certificate not trusted without the CA (no silent downgrade)" bash -c "! curl -fsS -m 5 https://localhost:8443/api/health >/dev/null 2>&1"
rows=$("${PROD[@]}" exec -T db psql -U ecogrid -d ecogrid -tAc "select count(*) from telemetry_readings" | tr -d '[:space:]')
check "prod: telemetry persisted in PostgreSQL ($rows rows)" test "${rows:-0}" -gt 0

echo
echo "COMPOSE E2E: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
