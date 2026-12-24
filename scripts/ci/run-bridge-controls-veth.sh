#!/usr/bin/env bash
# Run from module root. Requires root/CAP_NET_ADMIN, iproute2, Go and installed
# official pinned binaries. Deliberately does not download or change product code.
set -euo pipefail
[[ $(uname -s) == Linux ]] || { echo "Fix: use native Linux with network namespaces" >&2; exit 2; }
[[ $EUID == 0 ]] || { echo "Fix: run as root with CAP_NET_ADMIN" >&2; exit 2; }
: "${SINGBOX_BIN:?Set SINGBOX_BIN to installed official sing-box 1.14.11}"
: "${XRAY_BIN:?Set XRAY_BIN to installed official Xray 26.12.22}"
: "${PC_EVIDENCE:?Set PC_EVIDENCE to a fresh absolute evidence output directory}"
[[ "$PC_EVIDENCE" = /* ]] || { echo "Fix: PC_EVIDENCE must be absolute" >&2; exit 2; }
[[ -f go.mod && -f internal/singconf/persistent_control_test.go ]] || { echo "Fix: run from module root with persistent_control_test.go installed" >&2; exit 2; }
for cmd in ip go sha256sum; do command -v "$cmd" >/dev/null || { echo "Fix: install $cmd" >&2; exit 2; }; done
[[ -x "$SINGBOX_BIN" && -x "$XRAY_BIN" ]] || { echo "Fix: core paths must be executable" >&2; exit 2; }
[[ "$SINGBOX_BIN" = /* && "$XRAY_BIN" = /* ]] || { echo "Fix: use absolute core executable paths" >&2; exit 2; }
mkdir -p "$PC_EVIDENCE"
[[ ! -e "$PC_EVIDENCE/stand.txt" ]] || { echo "Fix: use a fresh evidence directory" >&2; exit 2; }
client="pc-c-$$"; server="pc-s-$$"; a="pc-a-$$"; b="pc-b-$$"
testbin="$(mktemp /tmp/pc-controls.XXXXXX)"
cleanup() {
  for ns in "$client" "$server"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill -KILL 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del "$a" 2>/dev/null || true
  rm -f "$testbin"
}
trap cleanup EXIT INT TERM
# Resolve modules/toolchains and compile before entering a namespace with no
# default route. The actual test binary must not need network downloads.
go test -c -o "$testbin" ./internal/singconf 2>&1 | tee "$PC_EVIDENCE/compile.log"
ip netns add "$client" || { echo "Fix: run as root with namespace/CAP_NET_ADMIN permission" >&2; exit 2; }
ip netns add "$server"
ip link add "$a" type veth peer name "$b"
ip link set "$a" netns "$client"; ip link set "$b" netns "$server"
ip -n "$client" link set lo up; ip -n "$server" link set lo up
ip -n "$client" addr add 10.203.0.2/24 dev "$a"; ip -n "$server" addr add 10.203.0.1/24 dev "$b"
ip -n "$client" link set "$a" mtu 1500 up; ip -n "$server" link set "$b" mtu 1500 up
{
  date -u +%FT%TZ; uname -a; go version
  "$SINGBOX_BIN" version; "$XRAY_BIN" version
  sha256sum "$SINGBOX_BIN" "$XRAY_BIN" internal/singconf/persistent_control_test.go "$0"
  ip -n "$client" -details addr; ip -n "$server" -details addr
  echo "Client namespace=$client own HTTP+UDP=10.203.0.2; server namespace=$server own TLS VPN=10.203.0.1; veth MTU=1500"
} > "$PC_EVIDENCE/stand.txt"
export PERSISTENT_CONTROLS=1 PC_TARGET_IP=10.203.0.2 PC_SERVER_IP=10.203.0.1
export PC_SERVER_PREFIX="[\"ip\",\"netns\",\"exec\",\"$server\"]"
# pipefail preserves failures. No retries, payload reductions or UDP skips.
set +e
ip netns exec "$client" "$testbin" -test.timeout=6m -test.v -test.run '^TestPersistentBridgeControls$' 2>&1 | tee "$PC_EVIDENCE/traffic.log" | go tool test2json -t > "$PC_EVIDENCE/go-test.jsonl"
status=${PIPESTATUS[0]}
set -e
printf '%s\n' "$status" > "$PC_EVIDENCE/exit-code.txt"
exit "$status"
