# Real Windows core comparison

Runs `internal/app.App` in-process, using its real core executables and TUN/WFP
implementation. All VLESS peers, HTTPS/download/echo targets and certificates are
ephemeral fixtures on the runner. The existing status-on safety probe and core
DNS still need Internet access. No subscription or service credentials are used.

## Dispatch

The existing `windows-bench.yml` workflow remains the historical base/head speed
bench by default. New modes run both engine slots on the **same** Windows runner:

```sh
# Harness validation: same production implementation in both slots.
gh workflow run windows-bench.yml --repo lucudar/luch --ref feat/corecmp \
  -f steps=corecmp -f engines="xray xray" -f rounds=5
gh workflow run windows-bench.yml --repo lucudar/luch --ref feat/corecmp \
  -f steps=soak -f engines="xray xray" -f soak_minutes=10

# Real comparison, after integrating the persistent core on this branch.
gh workflow run windows-bench.yml --repo lucudar/luch --ref feat/corecmp \
  -f steps=kspaths -f engines="xray luch"
# Same harness on the fixed pre-all-paths-guard baseline (expected red).
gh workflow run windows-bench.yml --repo lucudar/luch --ref feat/corecmp \
  -f steps=kspaths -f engines="xray luch" -f kspaths_base=true
gh workflow run windows-bench.yml --repo lucudar/luch --ref feat/corecmp \
  -f steps=corecmp -f engines="xray luch" -f rounds=5
gh workflow run windows-bench.yml --repo lucudar/luch --ref feat/corecmp \
  -f steps=soak -f engines="xray luch" -f soak_minutes=150
```

Artifacts are named `bench-<run-id>`; comparison files live in `wincheck-out`
(the artifact uploader may flatten that common root). Download with:

```sh
gh run download RUN_ID --repo lucudar/luch --dir evidence/RUN_ID
```

The source SHA is saved alongside samples. `-engine xray|luch` applies to every
ordinary wincheck harness. `-engines "xray luch"` sets the two comparison slots.
The workflow conditionally runs `go run ./tools/prepare` and builds `luch-core/`
with Go 1.27.5 if present, and
places `luch-core.exe` in the same downloaded core directory. An absent directory
is a clean build skip, **not proof that the luch engine ran**. Inspect observed
`process_names`, not just requested `engine`.

## Measurements

`kspaths` exercises manual/automatic selection, client termination and another
server click, TUN -> system proxy -> TUN, a stopped remote peer, recovery and
explicit Disconnect. Its monitor adds physical IPv4 TCP SYN canaries to the UDP
canaries. Both must pass an off-VPN positive control before the test and after
Disconnect. Each TUN operation and the failed-peer interval are strict safety
checks. Transition cutoffs snapshot the Windows QPC
clock in the actual status-on callback, not a later polling observation.
`kspaths-canaries.jsonl` retains WinDivert's kernel capture timestamps, and
operation rows retain half-open QPC measurement windows. A queued packet captured
before the proxy-to-TUN click is not a transition leak; every packet captured
inside a strict protected window remains a failure. A short receive-queue drain precedes
classification. Both core executables are temporarily held aside for dead-core
tests, preventing the watchdog from restarting or falling back to the other
engine before the requested click; the running fixture peers are unaffected.

The owner's mode-transition contract distinguishes the start of proxy -> TUN
from an already protected TUN session: until the explicit filters-first log
marker, arbitrary raw TCP/UDP still have stable-proxy semantics and are counted
in `proxy_to_tun_before_Block_info`. The marker is mandatory; its absence is a
failure. From its millisecond (inclusive, conservatively rounded down on the
QPC clock) through Disconnect, raw canaries must be zero. No other protected
path gets this allowance. The raw kernel timestamps, marker boundary and QPC
frequency remain in the artifact, including every pre-Block packet.

Proxy-aware HTTPS is stricter throughout the **whole** mode transition,
including before Block: a background client re-reads the installed Windows
system proxy for each request. A read-only physical-interface WinDivert filter
for the fixture HTTPS destination must see zero physical HTTPS packets; it
detects a setting-removal/direct-fallback gap even if no HTTP response arrives.

Stable system proxy mode deliberately does not capture raw UDP or applications
ignoring the proxy. Those canaries are separate **information** samples, on both
engines and the baseline. The harness reads the installed Windows proxy and
requires HTTPS to traverse it and reach a fixture peer; after killing the proxy
core this proxy-aware request must fail without reaching either peer. It does
not claim arbitrary raw-packet protection in stable proxy mode.

`kspaths_base=true` checks out the fixed `cf3dd18` engine/core code on the runner
but overlays this branch's identical `cmd/wincheck`; artifacts retain both source
and harness SHAs. This input affects only `steps=kspaths`.

`corecmp` runs five or more rounds per slot, alternating slots each round. Each
round covers kill switch off and on; a fresh harness/session is intentional.
It times connect, A->B, B->A, an added site rule and eighteen more switches:
twenty server switches total per session. Every change has four established
direct TCP echoes, four established proxied TCP echoes and UDP loss measurement.
Direct echoes have a non-TUN local source; proxied echoes must have a TUN source.
A public-looking `1.2.3.4` target is redirected by the selected server to fixtures;
it is not the TEST-NET address misclassified as private in the older speed bench.
Xray 26 fixture outbounds explicitly permit their local redirect targets.

`on_ms` is click to the status-on event timestamp. `https_ms` is click to the
first successful local HTTPS request observed by the selected peer, polled
concurrently with the operation. Poll retries are 100 ms apart, and failed
attempts can take up to two seconds: this is measured availability with finite
resolution, not a packet-level transition timestamp. The completion signal is
a fresh status transition into `on`; a future in-place engine must emit that
signal for Connect/SaveSettings, even if it retains the process and adapter.

Downloads run ten seconds each with one and four connections. CPU percent is
percent of one logical CPU; RSS, private bytes, handles, threads and CPU seconds
are native Windows process counters, excluding peer fixture PIDs. Resources are
sampled after connect, at each download end and after twenty switches.
IfIndex/LUID and PID identities are saved before/after each operation.
Windows can reuse adapter identifiers: equal identities do not prove continuity.
After the throughput and twenty ordinary server switches, each session also
performs twenty **forced process restarts** for each engine. The harness toggles
the TUN MTU between 9000 and 8999 through the existing build hook and triggers a
SaveSettings reconnect with an added site rule. Fixed `inbounds` changes must
produce `Session.ErrRestart` on luch; observed PID change is required on both
engines. This phase does not change the preceding throughput measurement.
`corecmp-operations.txt` reports attempted/failed operations and TUN-probe losses
separately for server switches and forced restarts. Failed measurements remain
failed; one explicitly labeled recovery connect can let the remaining planned
attempts run, but never retries/removes the failed observation. If that recovery
also fails, the session is aborted and later sessions still run; the tables show
actual attempts, not an invented full denominator.

`corecmp-adapters.jsonl` records native interface enumeration, adapter-by-name
lookup, addresses and client PIDs at every change, polled every 50 ms while an
operation runs. Unlike post-error dumps, this includes the interval before app
error cleanup. Failed operations also save Windows adapter/address/route dumps.
The app's "adapter disappeared" message alone cannot distinguish missing object,
missing expected address or lookup failure; use these traces to distinguish them.

`soak -soak 100m` means **100 connected minutes per slot**, split into four
25-minute blocks, alternating slots. Each block creates a new session (do not
interpret it as one uninterrupted 100-minute process lifetime). HTTPS runs every
five seconds, a throttled long download is kept open/reopened on failure, status
is sampled every second and resources/checkpoints every thirty seconds.
Switches occur every ten connected minutes and route changes every thirty
connected minutes across blocks. Switch and route operations also carry echo
and UDP measurements. Tables show request percentiles, stream gaps, RSS/handles,
CPU minutes and sampled outages. CPU excludes an exited process's time since
its last resource sample. Log-error counts recognize explicit error/fatal levels
and application error prefixes, not every line containing the word "error":
normal `common/errors` deprecation warnings and first adapter discovery misses
are excluded. This is not a complete parser of structured core diagnostics.

Samples are appended and synced as they arrive. To resume, invoke the same
binary/arguments/output directory; completed soak blocks are skipped and an
unfinished block resumes its remaining duration in a **new session**. Torn final
JSON writes are repaired; corruption in complete rows is fatal. Checkpoints
bound lost elapsed evidence to thirty seconds. Per-session CPU/stream counters
restart on resume; raw records explicitly mark resumed duration.
An explicit operation or safety failure writes `block_interrupted`, not
`block_complete`; that failed block is retried in full on resume so its scheduled
changes are not silently skipped.

## Safety and limitations

Only harness/precondition errors and safety violations fail the job. Bad
performance, broken established flows and UDP loss are observations, not
performance thresholds. Existing every-on probes require a real TUN adapter and
a fresh socket with a TUN local source. Selected-server access logs and local
HTTPS independently validate the intended proxy path.

The leak monitor is a read-only WinDivert NETWORK sniff on the physical IPv4
interface. A bound UDP canary is emitted every 50 ms to `1.2.3.5:45979`; it must
be observable with the VPN off (positive control), and no canary packet may be
observed during the measured kill-switch session. The sniffer never drops or
reinjects packets. This detects a physical-egress opening for the exercised
process/protocol/interface, **not arbitrary packet leaks**: IPv6, other adapters,
other applications, other protocols, DHCP/ND and intervals before initial `on`
are not covered. A green run must not be described as a zero-packet-leak proof.

The two fixture peers use VLESS/TCP. An additional Hysteria pair is not included;
QUIC/Hysteria results cannot be inferred. This is a same-machine local-capacity
comparison, not a WAN/latency benchmark. Ordinary `bench` still provides its
existing WinDivert impairment variants separately.
