# Local protocol interoperability checks

Tests use only owned local HTTP/UDP/TLS fixtures and installed official cores.
They do not download binaries, import real subscriptions, or exercise Windows
TUN/WFP/UAC. Hysteria 1 is enabled in **trial mode with a visible warning**;
its official legacy binary is a **test server/reference only**, not a third
production core. The production HY1 client remains sing-box.

## Install the pinned test binaries

From the module root, outside any isolated namespace:

```sh
python3 -m unittest discover -s scripts/ci -p 'test_download_hy1_cores.py' -v
python3 scripts/ci/download_hy1_cores.py --os linux --destination /absolute/cores
# --os windows downloads the separately pinned Windows assets.
```

The downloader verifies the version-pinned official archive SHA256 before
extracting exact binary members. It writes `integrity.json`. It deliberately
does not extract/distribute Cronet: Naive is unsupported in this build.

## Sustained production-path controls (native Linux)

Requires root/CAP_NET_ADMIN, iproute2, Go 1.26.0, absolute executable paths,
and fresh evidence directories. Each runner creates its own two namespaces
joined by veth MTU1500, compiles outside them, and removes its processes and
namespaces on exit.

```sh
export XRAY_BIN=/absolute/cores/xray SINGBOX_BIN=/absolute/cores/sing-box
PC_EVIDENCE=/absolute/new-bridge-evidence \
  bash scripts/ci/run-bridge-controls-veth.sh
bash scripts/ci/run-xray-controls-veth.sh /absolute/new-direct-evidence
```

The permanent Go tests are `TestPersistentBridgeControls` (TUIC, AnyTLS and
explicit-insecure VLESS through authenticated Xray→SOCKS→sing-box) and
`TestPersistentDirectControls` (HY2 and VLESS Reality directly through Xray).
For each protocol one unchanged process chain carries 10 downloads and 10
uploads of 557056 bytes, a separate single20MiB transfer in **each** direction,
four parallel connections, and exact UDP1232 before/after. Payloads are checked
byte-for-byte; wrong SOCKS credentials and stopped servers must fail. Ordinary
`go test` skips the privileged controls.

## HY1 checks (explicit opt-in, known sustained limitation)

```sh
export HYSTERIA1_BIN=/absolute/cores/hysteria1
HY1_ARTIFACT_DIR=/absolute/new-hy1-evidence \
  bash scripts/ci/run-veth-diagnostic.sh "$PWD"
```

The portable `TestLocalHY1TrafficDiagnostic` can also run on loopback with
`HYSTERIA1_DIAGNOSTIC=1`, all three binary variables above, and
`HY1_ARTIFACT_DIR`; use `go test -count=1 -v -timeout=6m -run
'^TestLocalHY1TrafficDiagnostic$' ./internal/singconf`.
Its native reference results are recorded as non-required. The separate
`app-short` upload557056, download557056 and UDP1232 checks through the full app
chain are mandatory. Sustained HY1 network failures are non-blocking known
skips with counters and `passed:false`, never reported as successful transfers.
Optional
`HY1_APP_MODE` values are `singbox-direct`, `reference-direct`, `no-keepalive`,
and `down-10`. `reference-direct` runs the official 1.3.5 client and server,
without any sing-box or Xray process in the data path.
These diagnose the same scenario; they are not production fallbacks.

The sustained path still fails even without Xray, and the sustained official
1.3.5 reference pair also fails the same stand. The main thread therefore
enabled trial support rather than attributing this failure to sing-box.
Large operations not reached after an earlier failure are not reported as
passed. No root cause, stability fix or Windows runtime support is claimed.
