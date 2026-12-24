#!/usr/bin/env bash
# Test-only Linux stand. No production core/route/model changes.
# Usage: sudo env HYSTERIA1_BIN=/abs/hysteria SINGBOX_BIN=/abs/sing-box \
#   HY1_ARTIFACT_DIR=/abs/artifacts ./run-veth-diagnostic.sh /abs/app
set -euo pipefail
[[ $(uname -s) == Linux && $EUID == 0 ]] || { echo 'use isolated native Linux as root with CAP_NET_ADMIN'; exit 2; }
APP_ROOT="${1:-$(pwd)}"
: "${HYSTERIA1_BIN:?set absolute path to official Hysteria1 v1.3.5}"
: "${SINGBOX_BIN:?set absolute path to official sing-box v1.14.11}"
: "${XRAY_BIN:?set absolute path to official Xray v26.12.22 for full app acceptance}"
ARTIFACTS="${HY1_ARTIFACT_DIR:-$APP_ROOT/hy1-veth-artifacts}"
mkdir -p "$ARTIFACTS"
ARTIFACTS="$(cd "$ARTIFACTS" && pwd)"
[[ ! -e "$ARTIFACTS/stand.txt" ]] || { echo 'use a fresh evidence directory'; exit 2; }
command -v ip >/dev/null || { echo 'install iproute2'; exit 2; }
command -v go >/dev/null || { echo 'install Go matching go.mod'; exit 2; }
# Unique names prevent collisions. A dedicated disposable machine is required.
SUFFIX="$$"
CLIENT="luch-hy1-client-$SUFFIX"; SERVER="luch-hy1-server-$SUFFIX"
TMP="$(mktemp -d)"
cleanup(){
 for ns in "$CLIENT" "$SERVER"; do
  ip netns pids "$ns" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true
  ip netns del "$ns" 2>/dev/null || true
 done
 ip link del "h1c-$SUFFIX" 2>/dev/null || true
 rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$APP_ROOT"
go test -c -o "$TMP/hy1-diagnostic.test" ./internal/singconf || exit $?
ip netns add "$CLIENT" || exit $?
ip netns add "$SERVER" || exit $?
ip link add h1c-$SUFFIX type veth peer name h1s-$SUFFIX || exit $?
ip link set h1c-$SUFFIX netns "$CLIENT"; ip link set h1s-$SUFFIX netns "$SERVER"
ip -n "$CLIENT" addr add 10.203.0.2/30 dev h1c-$SUFFIX
ip -n "$SERVER" addr add 10.203.0.1/30 dev h1s-$SUFFIX
ip -n "$CLIENT" link set lo up; ip -n "$SERVER" link set lo up
ip -n "$CLIENT" link set h1c-$SUFFIX mtu 1500 up
ip -n "$SERVER" link set h1s-$SUFFIX mtu 1500 up
{
 uname -a
 ip -n "$CLIENT" address show
 ip -n "$SERVER" address show
 "$SINGBOX_BIN" version
 "$HYSTERIA1_BIN" --version
 sha256sum "$SINGBOX_BIN" "$HYSTERIA1_BIN"
} > "$ARTIFACTS/stand.txt" 2>&1
PREFIX="[\"$(command -v ip)\",\"netns\",\"exec\",\"$SERVER\"]"
set +e
ip netns exec "$CLIENT" env \
 HY1_APP_MODE="${HY1_APP_MODE:-}" HY1_ATTRIBUTION_PROBE="${HY1_ATTRIBUTION_PROBE:-}" XRAY_BIN="${XRAY_BIN:-}" HYSTERIA1_DIAGNOSTIC=1 HYSTERIA1_BIN="$HYSTERIA1_BIN" SINGBOX_BIN="$SINGBOX_BIN" \
 HY1_SERVER_HOST=10.203.0.1 HY1_TARGET_HOST=10.203.0.2 \
 HY1_SERVER_PREFIX="$PREFIX" HY1_ARTIFACT_DIR="$ARTIFACTS" \
 "$TMP/hy1-diagnostic.test" -test.v -test.run "${HY1_TEST_PATTERN:-^TestLocalHY1TrafficDiagnostic$}" -test.timeout 5m \
 > "$ARTIFACTS/go-test.log" 2>&1
STATUS=$?
cat "$ARTIFACTS/hy1-results.json" 2>/dev/null || true
printf '\nGo test exit: %s\n' "$STATUS"
exit "$STATUS"
