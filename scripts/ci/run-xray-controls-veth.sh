#!/usr/bin/env bash
# Native Linux only. No downloads, credentials, TUN/WFP, or third-party targets.
# Usage: XRAY_BIN=/absolute/path/to/verified/xray ./run-xray-controls-veth.sh [evidence-dir]
# Run from module root or set APP_DIR to it. Needs root, iproute2 and Go 1.26.
set -Eeuo pipefail
APP_DIR="${APP_DIR:-$(pwd)}"
OUT="${1:-$APP_DIR/xray-control-evidence-$(date -u +%Y%m%dT%H%M%SZ)}"
fail() { echo "PRECONDITION FAILED: $*"; exit 2; }
[[ $(uname -s) == Linux ]] || fail "use native Linux; Windows is unverified"
[[ $EUID == 0 ]] || fail "run as root with CAP_NET_ADMIN and namespace support"
command -v ip >/dev/null || fail "install iproute2"
command -v go >/dev/null || fail "install Go 1.26 (or Go 1.25.5 with automatic 1.26 toolchain)"
[[ -f "$APP_DIR/go.mod" && -f "$APP_DIR/internal/xrayconf/persistent_control_test.go" ]] || fail "cd to module root or set APP_DIR"
[[ ${XRAY_BIN:-} = /* && -x ${XRAY_BIN:-/not-set} ]] || fail "set XRAY_BIN to externally verified official executable; this runner never downloads"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
[[ ! -e "$OUT/stand.txt" ]] || fail "use a fresh output directory to preserve previous evidence"
XRAY_BIN="$(readlink -f "$XRAY_BIN")"
"$XRAY_BIN" version > "$OUT/xray-version.txt"
grep -q '^Xray 26\.12\.22 ' "$OUT/xray-version.txt" || fail "provide pinned Xray 26.12.22"
sha256sum "$XRAY_BIN" > "$OUT/xray-binary.sha256"
cd "$APP_DIR"
sha256sum internal/xrayconf/persistent_control_test.go "$0" > "$OUT/test-source.sha256"
{
  date -u --iso-8601=seconds
  uname -a
  go version
  echo "direct Xray controls; own local targets; no sing-box bridge; no TUN/WFP; Windows UNVERIFIED"
} > "$OUT/stand.txt"
suffix="$$"
client="dc-client-$suffix"
server="dc-server-$suffix"
left="dc-c-$suffix"
right="dc-s-$suffix"
testbin="$(mktemp /tmp/dc-controls.XXXXXX)"
cleanup() {
  rc=$?
  trap - EXIT
  for ns in "$client" "$server"; do
    # Kill residual children even if the test was interrupted.
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del "$left" 2>/dev/null || true
  rm -f "$testbin"
  printf '%s\n' "$rc" > "$OUT/exit-code.txt"
  exit "$rc"
}
trap cleanup EXIT
go test -c -o "$testbin" ./internal/xrayconf 2>&1 | tee "$OUT/compile.log"
ip netns add "$client"
ip netns add "$server"
ip link add "$left" type veth peer name "$right"
ip link set "$left" netns "$client"
ip link set "$right" netns "$server"
ip -n "$client" link set lo up
ip -n "$server" link set lo up
ip -n "$client" addr add 10.203.0.2/24 dev "$left"
ip -n "$server" addr add 10.203.0.1/24 dev "$right"
ip -n "$client" link set "$left" mtu 1500 up
ip -n "$server" link set "$right" mtu 1500 up
{
  echo "client namespace: $client"
  ip -n "$client" -details link
  ip -n "$client" addr
  ip -n "$client" route
  echo "server namespace: $server"
  ip -n "$server" -details link
  ip -n "$server" addr
  ip -n "$server" route
} >> "$OUT/stand.txt"
export XRAY_BIN XRAY_PERSISTENT_CONTROLS=1
export XRAY_CONTROL_CLIENT_IP=10.203.0.2 XRAY_CONTROL_SERVER_IP=10.203.0.1
export XRAY_CONTROL_SERVER_PREFIX="[\"ip\",\"netns\",\"exec\",\"$server\"]"
export XRAY_CONTROL_EVIDENCE="$OUT"
# pipefail preserves the actual failing test exit code. Never shrink/skip UDP.
ip netns exec "$client" "$testbin" -test.v -test.run '^TestPersistentDirectControls$' -test.timeout 6m \
  2>&1 | tee "$OUT/traffic.log" | go tool test2json -t > "$OUT/traffic.jsonl"
