#!/usr/bin/env python3
"""Generate overlay replacements under build/perf, leaving the source files intact."""
import json
import pathlib
import sys

src = pathlib.Path(sys.argv[1]).resolve()
out = pathlib.Path(sys.argv[2]).resolve()
out.mkdir(parents=True, exist_ok=True)
replace = {}
targets = {
    "main.go": [
        ('svc, err := app.New(opts)', 'perfDone := probehook.Begin("app.New"); svc, err := app.New(opts); perfDone()'),
        ('wapp = application.New(application.Options{', 'perfDone = probehook.Begin("application.New"); wapp = application.New(application.Options{'),
        ('win = wapp.Window.NewWithOptions', 'perfDone(); perfDone = probehook.Begin("window construction"); win = wapp.Window.NewWithOptions'),
        ('if err := app.Startup(svc); err != nil {', 'perfDone(); perfDone = probehook.Begin("app.Startup"); if err := app.Startup(svc); err != nil {'),
        ('if err := wapp.Run(); err != nil {', 'perfDone(); if err := wapp.Run(); err != nil {'),
    ],
    "internal/app/app.go": [
        ('st, err = store.Open(o.DataDir)', 'done := probehook.Begin("store.Open"); st, err = store.Open(o.DataDir); done()'),
        ('st, err := a.store.Load()', 'done := probehook.Begin("store.Load"); st, err := a.store.Load(); done()'),
    ],
    "internal/core/xray.go": [
        ('func (x *Xray) Version(ctx context.Context) (string, error) {', 'func (x *Xray) Version(ctx context.Context) (string, error) { defer probehook.Begin("core.Version")()'),
        ('func (x *Xray) Test(ctx context.Context, config []byte) error {', 'func (x *Xray) Test(ctx context.Context, config []byte) error { defer probehook.Begin("core.Test")()'),
        ('func (r *LocalRunner) Start(ctx context.Context, config []byte, logf LogFunc) (Instance, error) {', 'func (r *LocalRunner) Start(ctx context.Context, config []byte, logf LogFunc) (Instance, error) { defer probehook.Begin("core.Start")()'),
    ],
    "internal/prober/prober.go": [
        ('func WaitPorts(ctx context.Context, ports []int, inst core.Instance, timeout time.Duration) error {', 'func WaitPorts(ctx context.Context, ports []int, inst core.Instance, timeout time.Duration) error { defer probehook.Begin("WaitPorts")()'),
    ],
    "internal/core/stats.go": [
        ('func (s *Stats) Query(ctx context.Context, pattern string) (map[string]int64, error) {', 'func (s *Stats) Query(ctx context.Context, pattern string) (map[string]int64, error) { probehook.Count("stats.Query")'),
    ],
    "internal/app/engine.go": [
        ('due, why := pol.observe(time.Now(), st.UpTotal, st.DownTotal)', 'probehook.Count("monitor.tick"); due, why := pol.observe(time.Now(), st.UpTotal, st.DownTotal)'),
        ('func (a *App) fetchGeoOnce(c *connection) (bool, error) {', 'func (a *App) fetchGeoOnce(c *connection) (bool, error) { probehook.Count("geo.attempt")'),
    ],
}
for rel, edits in targets.items():
    text = (src / rel).read_text()
    text = text.replace('import (', 'import (\n"luch/build/perf/probehook"\n', 1)
    for before, after in edits:
        if before not in text:
            raise SystemExit(f"overlay anchor absent: {rel}: {before}; update instrumentation, not the measurement method")
        text = text.replace(before, after, 1)
    # Non-Go suffix keeps generated replacement packages out of `go test ./...`.
    dest = out / (rel.replace("/", "_") + ".txt")
    dest.write_text(text)
    replace[str(src / rel)] = str(dest)
(out / "overlay.json").write_text(json.dumps({"Replace": replace}, indent=2))
