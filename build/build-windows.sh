#!/usr/bin/env bash
# Builds the Windows x64 portable .zip from Linux (no Windows, no CGO needed).
#
#   build/build-windows.sh            -> ../release/Luch-<version>-windows-x64-portable.zip
#
# Needs: Go 1.26+ (luch-core switches itself to Go 1.27.5 through GOTOOLCHAIN), Node 20+ with npm, wails3 CLI v3.2.0 (go install
# github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0), curl, unzip, zip, sha256sum.
# Xray-core is downloaded from the official release and checked against its .dgst.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VERSION=${VERSION:-0.3.4}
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

SB_VERSION=${SB_VERSION:-$(sed -n 's/.*SingBoxVersion = "\([0-9.]*\)".*/\1/p' internal/core/singbox.go)}
SB_SHA256=${SB_SHA256:-8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405}
echo "== sing-box $SB_VERSION"
curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v$SB_VERSION/sing-box-$SB_VERSION-windows-amd64.zip" -o "$STAGE/sb.zip"
GOT=$(sha256sum "$STAGE/sb.zip" | cut -d' ' -f1)
[ "$GOT" = "$SB_SHA256" ] || { echo "sing-box zip checksum mismatch: $GOT != $SB_SHA256"; exit 1; }
unzip -q -o "$STAGE/sb.zip" -d "$STAGE/sb"
cp "$STAGE/sb/sing-box-$SB_VERSION-windows-amd64/sing-box.exe" "$PKG/core/"
cp "$STAGE/sb/sing-box-$SB_VERSION-windows-amd64/LICENSE" "$PKG/core/LICENSE-sing-box"
# The sing-box LICENSE is only a short GPL notice; GPL-3.0 requires the full text alongside the binary.
GPL_SHA256=3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986
GOT=$(sha256sum build/windows/licenses/GPL-3.0.txt | cut -d' ' -f1)
[ "$GOT" = "$GPL_SHA256" ] || { echo "GPL-3.0.txt checksum mismatch: $GOT"; exit 1; }
cp build/windows/licenses/GPL-3.0.txt "$PKG/core/GPL-3.0.txt"
printf 'sing-box %s (GPL-3.0), официальная сборка без изменений.\r\nИсходный код этой версии: https://github.com/SagerNet/sing-box/tree/v%s\r\nАрхив исходников: https://github.com/SagerNet/sing-box/archive/refs/tags/v%s.tar.gz\r\nSHA-256 архива сборки: %s\r\nПолный текст лицензии GPL-3.0: GPL-3.0.txt в этой папке.\r\n' "$SB_VERSION" "$SB_VERSION" "$SB_VERSION" "$SB_SHA256" > "$PKG/core/SOURCE-sing-box.txt"

echo "== luch-core (Xray-core library + Luch files, Go 1.27.5)"
(
  cd luch-core
  export GOTOOLCHAIN=go1.27.5
  go run ./tools/prepare | tee "$STAGE/luch-core-prepare.txt"
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false \
    -ldflags "-w -s -X main.Version=$VERSION" -o "$PKG/core/luch-core.exe" .
)
LC_XRAY=$(sed -n 's/^require github.com\/xtls\/xray-core //p' luch-core/go.mod)
LC_COMMIT=$(git rev-parse HEAD 2>/dev/null || echo unknown)
{
  printf 'luch-core %s: ядро Луча на библиотеке Xray-core (MPL-2.0, полный текст: LICENSE в этой папке).\r\n' "$VERSION"
  printf 'Исходный код: https://github.com/lucudar/luch/tree/%s/luch-core\r\n' "$LC_COMMIT"
  printf 'Xray-core: github.com/xtls/xray-core %s\r\n' "$LC_XRAY"
  printf 'Файлы Xray-core, добавленные или изменённые Лучом (MPL-2.0), лежат в luch-core/_xray:\r\n'
  sed -n 's/^luch file /  /p' "$STAGE/luch-core-prepare.txt" | sed 's/$/\r/'
} > "$PKG/core/SOURCE-luch-core.txt"

cp build/windows/README-RU.txt "$PKG/README-RU.txt"

ZIP="$OUT/Luch-$VERSION-windows-x64-portable.zip"
rm -f "$ZIP"
(cd "$STAGE" && zip -q -r -9 "$ZIP" Luch)
sha256sum "$ZIP" | sed "s#  .*/#  #" > "$ZIP.sha256"
echo "== done: $ZIP"
unzip -l "$ZIP"
