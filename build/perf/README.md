# Luch repeatable performance harness

No production source is changed. The resource run uses the production Go engine and
production frontend in Wails **server mode**, driven by headless Chromium. It is not a
Windows/WebView2 or native Linux/WebKit benchmark.

## Prerequisites

Run on an isolated medium Linux worker, not the shared `/work` machine:

- Go toolchain `go1.26.0`; Node/npm; Python; C compiler; curl, unzip.
- Wails Linux C dependencies. This worker installed `libgtk-3-dev`,
  `libwebkit2gtk-4.1-dev`, and `libwebkitgtk-6.0-dev`; the actual pinned Wails source
  references GTK4/WebKit6. A native build fails on Debian's older GTK4 APIs; the
  harness saves the native-build error and continues with the consistent server fallback.
- Run `npm ci` in the source's `frontend`, then
  `npx playwright install --with-deps chromium`.
- Official Xray `v26.12.22`, with the downloaded archive checked against its `.dgst`.
  This measurement used archive SHA256
  `70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e`.
- Unoccupied local ports `17999`, `18090`, and, for profiles only, `16069`.
  All are bound to loopback. `cmd/lab` supplies its own local servers and keys.

Keep this complete `build/perf` folder in the tested source tree. There are no new
Go/npm dependencies. `load.go` is standalone and excluded from ordinary package builds.

## Primary resource run

```bash
XRAY_BIN=/absolute/path/to/verified/xray \
WINDOWS_ZIP=/absolute/path/to/Luch-0.2.0-windows-x64-portable.zip \
PERF_WORK=/absolute/path/to/new-run-directory \
bash build/perf/measure.sh /absolute/path/to/app /absolute/path/to/0.2.0.json
```

The script builds JS/CSS, Linux server binary, attempts a native Linux binary, and
cross-compiles Windows with:

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
go build -tags production -ldflags "-w -s -H windowsgui"
```

Then it measures five fresh app processes and browser contexts, five explicit
`Connect(serverA.id)` calls after importing the lab subscription, and disconnected
idle, connected idle, and sustained-download phases. Each phase lasts at least
60 seconds. Downloads use repeated persistent HTTP requests for the lab's 4 MiB
payload, requiring at least 500 decimal MB. Three additional 500 MB transfers supply
the throughput median.

The browser is already running for the five launches. OS filesystem/page caches are
not flushed. The UI-ready marker waits for actual main-screen content and fonts,
then a double animation frame; this is a presentation-opportunity upper bound, not
a physical display scanout timestamp. Raw first-contentful-paint is also retained,
but can include the top bar before the main screen is ready.

Every run creates new empty app-data folders, even when `PERF_WORK` is reused.
No automatic server-selection timing is claimed: the same local Reality/Vision
server A is selected explicitly. The local proxy's no-auth test override is enabled;
normal monitor timings are retained. Geo databases are absent; attempted background
geo fetches go through the local test server and fail, with retries included.

CPU/RSS come from one-second `/proc` samples: 100% is one logical CPU; app is its
single process, cores are its descendant Xray/sing-box processes, UI is Chromium
and all descendants. Core totals exclude the lab server. Summed RSS double-counts
shared pages and is not proportional-set size. A reported zero CPU means no timer
ticks were observed, not zero instructions.

`WINDOWS_ZIP` supplies the portable package template: its executable is replaced
with the fresh cross-build and the contents recompressed with deflate level 9 and
fixed timestamps. Original-release and rebuilt sizes are separately labelled.
Without a template the output zip contains only the executable, explicitly labelled.

## Separate diagnostics

```bash
XRAY_BIN=/absolute/path/to/verified/xray \
bash build/perf/profile.sh /absolute/path/to/app \
  /absolute/path/to/completed-resource-run \
  /absolute/path/to/new-diagnostic-run
```

Only this run links `probehook`, using `go build -overlay`. Generated replacements
live under `build/perf/overlay` with `.txt` suffixes so they cannot become packages.
The hook records startup stages, actual stats/monitor/geo call counts, Go CPU and
allocation profiles, and a startup runtime trace. Allocation snapshots are flushed
with two garbage-collection cycles; allocation sampling is 64 KiB. Profiler costs
are included in the raw allocation profiles: do not call their totals application
allocation totals. CDP traces and DOM mutation/long-task observations cover all
three phases. Diagnostic resource measurements must not replace primary results.

`summary.json` describes trace event counts/durations and measured call counts;
`*.pb` opens in `go tool pprof`, `startup-go.trace` in `go tool trace`, and
`*.trace.json` in Chromium DevTools/Perfetto. The hook listens only on loopback and
is never linked by the ordinary build.

## Later comparison

Use the exact same scripts, local lab, Xray binary, worker class, sample duration,
viewport, and browser build on the later source tree. No production service methods
or fields are replaced. Added JSON fields are tolerated. To reuse the baseline's
browser/runtime rather than a later frontend dependency:

```bash
PLAYWRIGHT_MODULE=/path/to/baseline/frontend/node_modules/playwright/index.mjs \
XRAY_BIN=/path/to/the/same/xray WINDOWS_ZIP=/path/to/later-portable-template.zip \
PERF_WORK=/path/to/new-run \
bash /path/to/this/build/perf/measure.sh /path/to/later/app /path/to/0.3.0.json
```

For strict fixture parity across versions, optionally set `PERF_LAB_SOURCE` to
an absolute Go source filename (for example, the baseline's
`cmd/lab/main_linux.go`). The default remains `./cmd/lab` in each tested source.
This changes only which local lab helper is compiled, not application code,
timings, selectors, traffic size, or sample duration. Use the exact same baseline
lab source for both versions when comparing snapshots whose labs differ.

Record every changed condition; do not describe a native-Windows or real-network
speed improvement using these local Linux numbers.

## Checks

```bash
bash -n build/perf/measure.sh build/perf/profile.sh
node --check build/perf/measure.mjs
go build -o /tmp/luch-perf-load build/perf/load.go
python3 build/perf/selftest.py /tmp/luch-perf-load
go test -tags server ./...
go vet -tags server ./...
cd frontend && npm run check && npm test
```

The self-test verifies exact byte/request accounting through an own loopback HTTP
proxy stub and rejects a truncated payload. It does not contact the public IP in
the request URL: the proxy stub handles the absolute-form request locally.
