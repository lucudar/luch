#!/usr/bin/env bash
# Diagnostic pass only. Its resource numbers must never replace measure.sh results.
set -euo pipefail
SRC="$(realpath "${1:?APP_SOURCE}")"
BASE="$(realpath "${2:?completed baseline PERF_WORK directory}")"
export PERF_WORK="$(realpath -m "${3:?new diagnostic work directory}")"
export PERF_OUTPUT="$PERF_WORK/profile.json" PERF_SOURCE="$SRC"
export PATH="/usr/local/go/bin:$PATH" GOTOOLCHAIN=go1.26.0
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$PERF_WORK/bin/core"
cp "$BASE/bin/"{luch,Luch.exe,lab,load} "$PERF_WORK/bin/"
cp "${XRAY_BIN:?verified Xray binary}" "$PERF_WORK/bin/core/xray"
cd "$SRC"
python3 "$HERE/profile-overlay.py" "$SRC" "$SRC/build/perf/overlay"
go build -overlay "$SRC/build/perf/overlay/overlay.json" -tags production,server -o "$PERF_WORK/bin/luch-profile" .
export PERF_PROFILE=1 PERF_APP_BIN="$PERF_WORK/bin/luch-profile"
export PLAYWRIGHT_MODULE="${PLAYWRIGHT_MODULE:-$SRC/frontend/node_modules/playwright/index.mjs}"
node "$HERE/measure.mjs"
for phase in disconnected-idle connected-idle load; do
  go tool pprof -top -nodecount=30 "$PERF_APP_BIN" "$PERF_WORK/$phase-cpu.pb" >"$PERF_WORK/$phase-cpu.txt"
  go tool pprof -top -alloc_space -nodecount=30 -base "$PERF_WORK/$phase-alloc-before.pb" "$PERF_APP_BIN" "$PERF_WORK/$phase-alloc-after.pb" >"$PERF_WORK/$phase-alloc.txt"
done
go tool trace -pprof=sched "$PERF_WORK/startup-go.trace" >"$PERF_WORK/startup-sched.pb"
go tool pprof -top "$PERF_WORK/startup-sched.pb" >"$PERF_WORK/startup-sched.txt"
python3 "$HERE/summarize.py" "$PERF_WORK"
