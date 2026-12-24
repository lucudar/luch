#!/usr/bin/env bash
# Run only on an isolated Linux worker. No production source is modified.
set -euo pipefail
SRC="$(realpath "${1:?usage: measure.sh APP_SOURCE OUTPUT_JSON}")"
OUT="$(realpath -m "${2:?output JSON required}")"
HERE="$(cd "$(dirname "$0")" && pwd)"
export PERF_SOURCE="$SRC" PERF_OUTPUT="$OUT"
export PERF_WORK="${PERF_WORK:-$(dirname "$OUT")/run}"
export XRAY_BIN="${XRAY_BIN:?set XRAY_BIN to verified official Xray v26.12.22}"
export PATH="/usr/local/go/bin:$PATH"
export GOTOOLCHAIN=go1.26.0
mkdir -p "$PERF_WORK/bin" "$(dirname "$OUT")"
cd "$SRC/frontend"
npm ci >"$PERF_WORK/npm-ci.log" 2>&1
npm run build >"$PERF_WORK/frontend-build.log" 2>&1
cd "$SRC"
go build -tags production,server -ldflags "-w -s" -o "$PERF_WORK/bin/luch" . >"$PERF_WORK/linux-build.log" 2>&1
if ! go build -tags production -ldflags "-w -s" -o "$PERF_WORK/bin/luch-native" . >"$PERF_WORK/linux-native-build.log" 2>&1; then
  printf '%s\n' 'Native Linux unavailable; retain error log and use documented server-mode fallback.'
fi
go build -o "$PERF_WORK/bin/lab" "${PERF_LAB_SOURCE:-./cmd/lab}" >>"$PERF_WORK/linux-build.log" 2>&1
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags production -ldflags "-w -s -H windowsgui" -o "$PERF_WORK/bin/Luch.exe" . >"$PERF_WORK/windows-build.log" 2>&1
go build -o "$PERF_WORK/bin/load" "$HERE/load.go"
mkdir -p "$PERF_WORK/bin/core"
cp "$XRAY_BIN" "$PERF_WORK/bin/core/xray"
# Resolve Playwright from the source tree without adding any package dependencies.
export PLAYWRIGHT_MODULE="${PLAYWRIGHT_MODULE:-$SRC/frontend/node_modules/playwright/index.mjs}"
node "$HERE/measure.mjs"
python3 "$HERE/assets.py" "$OUT"
