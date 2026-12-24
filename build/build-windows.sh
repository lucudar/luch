#!/usr/bin/env bash
# Builds the Windows x64 portable .zip from Linux (no Windows, no CGO needed).
#
#   build/build-windows.sh            -> ../release/Luch-<version>-windows-x64-portable.zip
#
# Needs: Go 1.26+, Node 20+ with npm, wails3 CLI v3.2.0 (go install
# github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0), curl, unzip, zip, sha256sum.
# Xray-core is downloaded from the official release and checked against its .dgst.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VERSION=${VERSION:-0.2.0}
XRAY_TAG=${XRAY_TAG:-$(sed -n 's/.*CoreVersion = "\(v[0-9.]*\)".*/\1/p' internal/brand/brand.go)}
OUT=${OUT:-$ROOT/../release}
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"; rm -f "$ROOT"/wails_windows_amd64.syso' EXIT
PKG="$STAGE/Luch"
mkdir -p "$PKG/core" "$OUT"

echo "== frontend"
if [ -f frontend/package.json ]; then
  (cd frontend && npm ci --no-audit --no-fund && npm run build)
fi
test -f frontend/dist/index.html || { echo "frontend/dist/index.html missing"; exit 1; }

echo "== resources (icon, manifest, version info)"
wails3 generate syso -arch amd64 -icon build/windows/icon.ico -manifest build/windows/wails.exe.manifest \
  -info build/windows/info.json -out wails_windows_amd64.syso

echo "== Luch.exe"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags production -trimpath -buildvcs=false \
  -ldflags "-w -s -H windowsgui -X luch/internal/brand.Version=$VERSION" -o "$PKG/Luch.exe" .

echo "== Xray-core $XRAY_TAG"
BASE="https://github.com/XTLS/Xray-core/releases/download/$XRAY_TAG/Xray-windows-64.zip"
curl -fsSL "$BASE" -o "$STAGE/xray.zip"
curl -fsSL "$BASE.dgst" -o "$STAGE/xray.zip.dgst"
WANT=$(sed -n 's/^SHA2-256= *//p' "$STAGE/xray.zip.dgst" | tr -d '\r' | tr 'A-F' 'a-f')
GOT=$(sha256sum "$STAGE/xray.zip" | cut -d' ' -f1)
[ -n "$WANT" ] && [ "$WANT" = "$GOT" ] || { echo "Xray zip checksum mismatch: $GOT != $WANT"; exit 1; }
unzip -q -o "$STAGE/xray.zip" xray.exe wintun.dll LICENSE LICENSE-Wintun -d "$PKG/core"

cp build/windows/README-RU.txt "$PKG/README-RU.txt"

ZIP="$OUT/Luch-$VERSION-windows-x64-portable.zip"
rm -f "$ZIP"
(cd "$STAGE" && zip -q -r -9 "$ZIP" Luch)
sha256sum "$ZIP" | sed "s#  .*/#  #" > "$ZIP.sha256"
echo "== done: $ZIP"
unzip -l "$ZIP"
