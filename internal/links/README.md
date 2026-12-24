# `links.Parse`

Offline import seam: `Parse(text string) ([]model.Server, error)`.
Non-standard dependency: **`gopkg.in/yaml.v3 v3.0.1`**.
Implementation is independent; no GPL application/core source is copied or linked.

## Formats and core selection (0.3.0)

- URI lists, whole-subscription base64 (standard/URL-safe, padded/unpadded and
  folded), Clash YAML/JSON `proxies`, Xray JSON and sing-box JSON.
- Existing Xray protocols: VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP/HTTPS.
  TCP/RAW, WS, gRPC, XHTTP/SplitHTTP, HTTPUpgrade, Hysteria transport; TLS/Reality,
  SNI/ALPN/fingerprint, VLESS flow, WS path/Host, gRPC options and XHTTP extras.
- **`hysteria://` / `hy://` is HY1**, not HY2. Enabled through sing-box in
  **trial mode**, with visible note: «Hysteria 1 работает в пробном режиме:
  большие передачи могут зависнуть». The sustained stand also fails with the
  official 1.3.5 client/server pair, so it does not justify attributing the
  issue to sing-box; the limitation remains disclosed, not claimed fixed.
  Short full-app-chain TCP/UDP checks are mandatory in the opt-in integration
  suite; sustained HY1 failures retain counters as known non-blocking skips.
  URI auth/obfs
  (`obfs=xplus&obfsParam=password`), hopping, TLS, up/down bandwidth; Clash
  `auth-str` is plaintext, `auth` is base64 bytes and remains base64.
  Native JSON `type:hysteria` is sing-box HY1; Xray `protocol:hysteria` is HY2
  only when its settings explicitly have `version:2`. A simple independent
  Xray-shaped HY1 (`version:1` in both settings and hysteriaSettings) is adapted
  to trial sing-box; dependent/extended/pinned HY1 peers stay Unsupported.
- **`hy2://` / `hysteria2://` is HY2**. Basic links and compatible Salamander
  obfs, UDP port hopping, provider bandwidth hints, ALPN and full-certificate pins select Xray.
  Sing-box-specific variants (e.g. Gecko or `bbr_profile`) select sing-box. Native sing-box JSON remains sing-box even for HY2.
- **TUIC v5** (`tuic://UUID:password@host:port`) always sing-box:
  congestion control, UDP relay mode, explicit 0-RTT, heartbeat, TLS and ALPN.
  TUIC v4 tokens are retained Unsupported.
- **AnyTLS** (`anytls://password@host:port`) always sing-box:
  TLS/SNI/ALPN/uTLS fingerprint, idle session timeouts and minimum idle sessions.
- Additional sing-box support: Shadowsocks legacy/extra built-in methods via
  URI/Clash/JSON; native sing-box JSON Shadowsocks, VLESS, VMess, Trojan,
  SOCKS, HTTP and SSH.
  `ssh://user:password@host:22?host_key=...` requires an explicit host key.
  No implicit insecure SSH fallback.
- Naive (`naive+https://` and native sing-box JSON) is parsed and retained
  **Unsupported in this build**. It needs the companion Chromium Cronet library;
  the portable package does not distribute that library. Importing a valid
  outbound must not claim that the bundled executable alone can run it.
- Standalone ShadowTLS, selector/urltest, removed WireGuard outbounds, SSR,
  plugins, dependent detour chains and unimplemented extensions stay visible
  with an Unsupported reason. ShadowTLS alone is a stream wrapper, not a proxy.
  WireGuard `endpoints` and arbitrary sing-box top-level sections are not imported.

Hopping supports query `mport`/`ports` and Hysteria authority port lists/ranges
(`host:443,5000-5100`, including bracketed IPv6), with `hopInterval` or
`hop-interval`. Duplicate/ambiguous specifications are rejected.
Sing-box ranges normalize to `["443:443","5000:5100"]`; Xray uses its validated
`streamSettings.finalmask.udp` Salamander then `udphop` masks.
Xray requires whole-second hopping intervals of at least five seconds; shorter
intervals remain Unsupported, not silently changed or moved to another core.

### Provider extensions (0.3.2)

Synthetic regression forms are based on these public emitter revisions:

- [3x-ui hysteriaLinkParams/genHysteriaLink](https://github.com/MHSanaei/3x-ui/blob/10b8dc2800e1d4260ff88a77a94007b17246a24c/internal/sub/service.go#L1747-L1882):
  explicit `security=tls` is accepted for HY1/HY2. Other security modes remain
  unsupported. `fp` is preserved but a visible note says TCP TLS fingerprint
  selection does not apply to Hysteria QUIC; no fingerprint parity is promised.
- [Remnawave buildHysteria2Link](https://github.com/remnawave/backend/blob/6853666801d6d1925b6aec55824106100485777a/src/modules/subscription-template/generators/xray.generator.service.ts#L174-L212):
  `fm` JSON translates a narrow validated subset: Salamander, intervalRemote
  UDP hopping, BBR/Brutal bandwidth. Duplicate standard obfs fields must agree;
  unknown masks/options, conflicting fields or changed mask order stay Unsupported.
- [3x-ui native genHy](https://github.com/MHSanaei/3x-ui/blob/10b8dc2800e1d4260ff88a77a94007b17246a24c/internal/sub/json_service.go#L1164-L1200):
  standalone simple HY1 JSON is extracted without importing DNS, routes or listeners.

Unknown presentation metadata is ignored with a visible note naming the key,
never its value. Security/transport-sensitive names/prefixes (including unknown
obfuscation, certificate verification, endpoint, protocol and bandwidth options)
remain Unsupported. Arbitrary unknown future semantics cannot be inferred.
Reasons use `Параметр <key>: <fixed reason>`; only ASCII
`[A-Za-z][A-Za-z0-9_-]{0,31}` keys are reflected, otherwise `неизвестный`.
ECH/VCN and unrepresentable extensions are not silently dropped.

Older failed URI imports did not retain unknown query parameters: a saved
sing-box outbound alone cannot prove that a pin/mask was not lost. Refresh the
source subscription (or re-import an offline link) with the new parser rather
than blindly clearing the historical generic Unsupported reason.

The opt-in `xrayconf.TestLocalProviderHysteriaHopping` uses two loopback UDP
forwarders sharing one upstream socket. For `fm` alone and `security+fp+fm`
it verifies traffic for longer than the five-second interval, packet/response
counters on both advertised ports, complete payloads and failure after the
VPN server stops. The shorter single-port fixtures prove parameter fidelity,
not a port change. These Linux proxy tests do not establish Windows TUN/WFP.

## Outbound seam and security

- `Core:"xray"` + `Outbound` uses the pinned **Xray v26.12.22** flat settings.
  Legacy single-address JSON stays available for xrayconf's normalizer.
- `Core:"singbox"` + `SingBox` contains one outbound for **sing-box v1.14.11**,
  never a complete sing-box configuration. `Outbound` and `FullConfig` are empty.
  TLS protocols explicitly include `tls.enabled:true`.
- Full sing-box JSON emits each non-service outbound separately. Independent
  peers survive alongside Unsupported selectors/dependent peers. Imported
  `inbounds`, `route`, `dns`, `experimental` and `endpoints` are **never retained**.
  Detour/resolver references, local paths, client credentials and system routing/
  interface controls are rejected recursively; builders independently revalidate.
  Unknown JSON fields still require core/build validation, not silent dropping.
- Full Xray JSON retains its historical `FullConfig` behavior; that is not
  permission to run arbitrary provider inbounds/routing. xrayconf owns validation.
- **TLS verification is never disabled by default.** Xray v26.12.22 removed
  `allowInsecure`: supported insecure TCP/WS/gRPC/HTTPUpgrade links switch to
  sing-box, while unrepresentable XHTTP/Xray-only options stay Unsupported.
  Full Xray configs with exactly one independent simple insecure proxy can
  also switch to sing-box: only that outbound is extracted, never the provider's
  inbounds/DNS/routes. Multi-proxy/chain/extended cases stay Unsupported.
  Explicit insecure flags
  are honored only for server connections and exposed as
  `Security:"tls-insecure"` plus `Notes`:
  “Проверка сертификата отключена в ссылке: сервер могут подменить”.
- URI/Clash `pcs` (v2rayN `BaseFmt.CertSha`), `pinSHA256`, `pin-sha256`/
  certificate fingerprint means SHA-256 over the **whole
  DER certificate**, never its public key. Hex/colon-hex/base64 pin values are
  normalized. Xray uses scalar hex `pinnedPeerCertSha256`; explicit insecure
  cannot cancel the pin. Notes disclose its
  pin-based replacement of normal hostname/chain checks. Sing-box 1.14.11 only
  accepts SPKI pins, so full-certificate pins on HY1/TUIC/AnyTLS, or combined
  with sing-box-only HY2 options, remain Unsupported. Native JSON
  `certificate_public_key_sha256` stays SPKI with unchanged semantics.
  All nonempty URI pin aliases are validated and compared after normalization;
  disagreement is rejected with the parameter name, never its value. HY1 `pcs`
  is rejected even with explicit insecure. URI pin aliases in native JSON
  outbound/TLS/settings fields are rejected when nonempty rather than passed
  to a core that might ignore them; exact empty strings are removed as no-ops.
  Null, structured and other non-string aliases are rejected. Use that core's
  native pin schema for actual certificate restrictions instead.
- Hysteria compatibility parameters are classified by meaning, not generic
  `min`/`max`/`connection`/`fast` prefixes. Empty unknown URI/Clash fields are
  ignored, including security-looking names. Neutral `type=hysteria|hysteria2|
  udp|tcp|raw`, `encryption=none`, `obfs=none`, `udp=1|true`, `fastopen=0|1`
  do not change protocol, TLS verification or core selection. Known performance
  hints (keepalive, BBR congestion control, receive windows, idle timeouts)
  are ignored with value-free named notes. A hop interval without port ranges
  is likewise ignored, but ranges supplied through `fm` make it active and
  subject to the usual validation/conflict checks.
  Nonempty ECH/VCN, SNI/TLS-disabling controls, UDP disablement, fragmentation,
  incompatible transports/encryption and unknown certificate/pin/TLS/verification
  fields remain Unsupported. Native JSON keeps its own schema and types.
- HY1 requires bandwidth. Provider hints are retained; only missing directions
  fall back to **20 Mbps up / 50 Mbps down**, visibly disclosed in `Notes`.
  Core builders apply Settings overrides above provider hints and these defaults.
  HY2 without explicit hints retains BBR behavior (no invented Brutal rates).

## Preservation and limits

- Recognized bad/unsupported entries survive with a fixed Russian reason; valid
  neighbors survive. Error/reason text never includes input, endpoints or secrets.
  The returned Servers **do contain secrets** and must not be logged/diagnosed.
- No network calls, plugin execution or deeplink command execution.
  Plain Happ/INCY import/add wrappers are decoded; encrypted `crypt*` links are
  **never decrypted** and their raw payload is not retained.
- Deterministic content IDs; names/metadata are untrusted provider-controlled
  strings. UI must escape them; diagnostics must omit them and configurations.
- Maximum 8 MiB input, 10,000 servers, six nested envelopes, one YAML document.
  Max 256 hopping ranges per list. Unsupported reasons are intentionally generic.

## Verification

```
go test ./internal/links
go test -race -cover ./internal/links
go vet ./internal/links
GOMAXPROCS=2 go test -run=^$ -fuzz=FuzzParse -fuzztime=30s -parallel=2 ./internal/links
GOOS=windows GOARCH=amd64 go test -c -o /tmp/links.test.exe ./internal/links
```

`XRAY_BIN=/path/xray SINGBOX_BIN=/path/sing-box go test ./internal/links`
additionally validates generated fixtures against both official pinned cores.
Fixtures use synthetic credentials and `.test` endpoints; `check`/`run -test`
do not contact servers. Real bridge traffic is owned by singconf integration
tests, not claimed by these parser-only checks. Windows TUN is not tested here.

Public references: https://sing-box.sagernet.org/en/docs/configuration/outbound/
and shared TLS docs (current docs may lead the pinned binary; real `check`
guards those differences), Hysteria public share-link conventions, INCY
https://docs.incy.cc/llms-full.txt and Happ public developer docs, and the
MPL-2.0 Xray schema at v26.12.22. No encrypted-link reverse engineering.
