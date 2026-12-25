//go:build windows

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var soakDuration = flag.Duration("soak", 100*time.Minute, "total connected soak time PER engine, split into four alternating blocks")

// streamMeter reopens a broken stream but never conceals that break or a stall.
type streamMeter struct {
	bytes   atomic.Int64
	breaks  atomic.Int64
	mu      sync.Mutex
	last    time.Time
	maxGap  time.Duration
	stalls  int
	stalled bool
}

func (s *streamMeter) gap(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := now.Sub(s.last)
	if g > s.maxGap {
		s.maxGap = g
	}
	if g > 2*time.Second && !s.stalled {
		s.stalls++
		s.stalled = true
	}
}
func (s *streamMeter) progress(n int) {
	s.gap(time.Now())
	s.bytes.Add(int64(n))
	s.mu.Lock()
	s.last = time.Now()
	s.stalled = false
	s.mu.Unlock()
}
func (s *streamMeter) values() map[string]float64 {
	s.gap(time.Now())
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]float64{"stream_bytes": float64(s.bytes.Load()), "stream_breaks": float64(s.breaks.Load()), "stalls_over_2s": float64(s.stalls), "longest_stream_gap_ms": ms(s.maxGap)}
}
func (s *streamMeter) run(ctx context.Context) {
	tr := (&cmpFixture{}).net.transport(false)
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr}
	for ctx.Err() == nil {
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+reauthTarget+":81/stream", nil)
		resp, err := cl.Do(req)
		if err == nil {
			b := make([]byte, 64<<10)
			for {
				n, e := resp.Body.Read(b)
				if n > 0 {
					s.progress(n)
				}
				if e != nil {
					break
				}
			}
			resp.Body.Close()
		}
		if ctx.Err() != nil {
			return
		}
		s.breaks.Add(1)
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Resume from durable checkpoints in the same output folder. An unfinished block
// resumes its remaining connected duration as a NEW session; this is explicit in
// the evidence and is not represented as uninterrupted process lifetime.
func soakResume(slot, block int) (elapsed time.Duration, complete bool) {
	f, err := os.Open(filepath.Join(*outDir, "soak.jsonl"))
	if err != nil {
		return 0, false
	}
	defer f.Close()
	rows, err := cmpRead(f)
	if err != nil {
		panic(err)
	}
	return cmpResume(rows, slot, block)
}

func soakStep() {
	if !expect(isAdmin(), "elevated", "real Windows soak") {
		return
	}
	es := cmpEngines()
	if es == nil {
		return
	}
	if err := cmpRecover(filepath.Join(*outDir, "soak.jsonl")); err != nil {
		panic(err)
	}
	if !expect(*soakDuration > 0 && *soakDuration <= 150*time.Minute, "soak duration", "PER-slot duration %s (maximum 150m)", *soakDuration) {
		return
	}
	f := cmpFixtures()
	defer func() { cmpWriteSummary(); soakTable() }()
	for block := 1; block <= 4; block++ {
		for slot, eng := range es {
			r := cmpRun{slot: slot + 1, round: block, engine: eng, ks: true, servers: f.servers}
			d := *soakDuration / 4
			elapsed, done := soakResume(slot+1, block)
			if done {
				logf("resume: slot %d block %d already complete", slot+1, block)
				continue
			}
			if elapsed >= d {
				elapsed = d - time.Millisecond
			}
			soakBlock(r, f, d, elapsed)
		}
	}
}

func soakBlock(r cmpRun, f *cmpFixture, d, prior time.Duration) {
	failedChecks := func() int {
		resMu.Lock()
		defer resMu.Unlock()
		n := 0
		for _, check := range results {
			if check.Status == "fail" {
				n++
			}
		}
		return n
	}
	failuresAtStart := failedChecks()
	leak := cmpLeakStart(f.idx)
	if !leak.control() {
		leak.close()
		return
	}
	h, a, b := f.harness(r.engine, true)
	defer h.close()
	if !r.on(h, f, "block_connect", f.a, func() error { return h.app.Connect(a.ID) }) {
		leak.close()
		return
	}
	time.Sleep(300 * time.Millisecond)
	leakBase := leak.count.Load()
	var logErrors atomic.Int64
	h.setLogHook(func(_ time.Time, line string) {
		l := strings.ToLower(line)
		if strings.Contains(l, "error") || strings.Contains(l, "failed") || strings.Contains(l, "ошиб") {
			logErrors.Add(1)
		}
	})
	startResource := cmpResources(r.servers)
	startResource["resumed_seconds"] = prior.Seconds()
	r.put("block_start", startResource, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	stream := &streamMeter{last: time.Now()}
	streamDone := make(chan struct{})
	go func() { defer close(streamDone); stream.run(ctx) }()
	defer func() { cancel(); <-streamDone }()
	start := time.Now()
	end := start.Add(d - prior)
	requestTick := time.NewTicker(5 * time.Second)
	defer requestTick.Stop()
	resourceTick := time.NewTicker(30 * time.Second)
	defer resourceTick.Stop()
	statusTick := time.NewTicker(time.Second)
	defer statusTick.Stop()
	baseElapsed := time.Duration(r.round-1)*d + prior
	nextSwitch := ((baseElapsed / (10 * time.Minute)) + 1) * (10 * time.Minute)
	nextRoute := ((baseElapsed / (30 * time.Minute)) + 1) * (30 * time.Minute)
	currentA := true
	pids, _ := cmpPIDs(r.servers)
	lastCPU := cpuOf(pids)
	cpuSeconds := 0.
	restarts, notOn := 0, 0
	requests, success := 0, 0
	var latency []float64
	var outageStart time.Time
	var longestOutage time.Duration
	updateOutage := func(ok bool) {
		now := time.Now()
		if !ok && outageStart.IsZero() {
			outageStart = now
		}
		if !outageStart.IsZero() {
			if gap := now.Sub(outageStart); gap > longestOutage {
				longestOutage = gap
			}
			if ok {
				outageStart = time.Time{}
			}
		}
	}
	sample := func(op string) {
		v := cmpResources(r.servers)
		ids, _ := cmpPIDs(r.servers)
		nowCPU := cpuOf(ids)
		if reflect.DeepEqual(ids, pids) && nowCPU >= lastCPU {
			cpuSeconds += (nowCPU - lastCPU).Seconds()
		}
		lastCPU = nowCPU
		pids = ids
		for k, x := range stream.values() {
			v[k] = x
		}
		v["elapsed_seconds"] = prior.Seconds() + time.Since(start).Seconds()
		v["cpu_minutes"] = cpuSeconds / 60
		v["core_restarts"] = float64(restarts)
		v["status_not_on_seconds"] = float64(notOn)
		v["engine_error_log_lines"] = float64(logErrors.Load())
		v["requests"] = float64(requests)
		v["successes"] = float64(success)
		if requests > 0 {
			v["success_rate_percent"] = float64(success) * 100 / float64(requests)
		}
		updateOutage(outageStart.IsZero())
		v["longest_outage_ms"] = ms(longestOutage)
		if len(latency) > 0 {
			v["latency_p50_ms"] = cmpQuantile(latency, .5)
			v["latency_p95_ms"] = cmpQuantile(latency, .95)
			v["latency_p99_ms"] = cmpQuantile(latency, .99)
		}
		if op == "block_complete" && failedChecks() > failuresAtStart {
			op = "block_interrupted"
		}
		r.put(op, v, nil, nil, nil)
	}
	operationFailed := false
	for time.Now().Before(end) {
		select {
		case <-statusTick.C:
			on := h.app.GetStatus().State == "on"
			if !on {
				notOn++
				updateOutage(false)
			}
			ids, _ := cmpPIDs(r.servers)
			if !reflect.DeepEqual(ids, pids) {
				// A PID change is counted once, including deliberate switches.
				if len(ids) > 0 {
					restarts++
				}
				pids = ids
				lastCPU = cpuOf(ids)
			}
			stream.gap(time.Now())
		case <-requestTick.C:
			requests++
			lat, err := f.net.ttfb()
			ok := err == nil
			if ok {
				success++
				latency = append(latency, ms(lat))
			}
			updateOutage(ok)
			v := map[string]float64{"success": 0, "elapsed_seconds": prior.Seconds() + time.Since(start).Seconds()}
			if ok {
				v["success"] = 1
				v["latency_ms"] = ms(lat)
			}
			r.put("https", v, err, nil, nil)
		case <-resourceTick.C:
			sample("checkpoint")
			cmpWriteSummary()
		}
		el := baseElapsed + time.Since(start)
		if el >= nextSwitch {
			s, srv := b, f.b
			if !currentA {
				s, srv = a, f.a
			}
			if !r.change(h, f, "soak_switch", srv, func() error { return h.app.Connect(s.ID) }) {
				operationFailed = true
				break
			}
			currentA = !currentA
			nextSwitch += 10 * time.Minute
		}
		if el >= nextRoute {
			srv := f.a
			if !currentA {
				srv = f.b
			}
			if !r.change(h, f, "soak_route", srv, func() error { return cmpRoute(h, r.round*100+int(el/time.Minute)) }) {
				operationFailed = true
				break
			}
			nextRoute += 30 * time.Minute
		}
	}
	cancel()
	<-streamDone
	// Prevent the deferred stop from receiving from an unclosed channel:
	// streamDone is closed, so a second receive returns immediately.
	h.checkOnOrder(fmt.Sprintf("soak slot %d block %d", r.slot, r.round))
	expect(leak.count.Load() == leakBase, "no physical-egress canary during soak", "%d leaked packets", leak.count.Load()-leakBase)
	op := "block_interrupted"
	if cmpBlockComplete(prior+time.Since(start), d, operationFailed || failedChecks() > failuresAtStart) {
		op = "block_complete"
	}
	sample(op)
	leak.close()
	_ = h.app.Disconnect()
}

func soakTable() {
	f, err := os.Open(filepath.Join(*outDir, "soak.jsonl"))
	if err != nil {
		return
	}
	rows, err := cmpRead(f)
	f.Close()
	if err != nil {
		fail("soak table", "%v", err)
		return
	}
	type group struct {
		lat                                                 []float64
		requests, success                                   float64
		start, end, max, hs, he, cpu, stalls, outage, bytes float64
	}
	g := map[string]*group{}
	for _, r := range rows {
		key := fmt.Sprintf("slot%d:%s", r.Slot, r.Engine)
		a := g[key]
		if a == nil {
			a = &group{}
			g[key] = a
		}
		v := r.Values
		switch r.Operation {
		case "https":
			a.requests++
			a.success += v["success"]
			if v["success"] == 1 {
				a.lat = append(a.lat, v["latency_ms"])
			}
		case "block_start":
			if a.start == 0 {
				a.start = v["rss_bytes"]
				a.hs = v["handles"]
			}
		case "checkpoint", "block_complete":
			if v["rss_bytes"] > a.max {
				a.max = v["rss_bytes"]
			}
			if r.Operation == "block_complete" {
				a.end = v["rss_bytes"]
				a.he = v["handles"]
				a.cpu += v["cpu_minutes"]
				a.stalls += v["stalls_over_2s"]
				a.bytes += v["stream_bytes"]
				if v["longest_outage_ms"] > a.outage {
					a.outage = v["longest_outage_ms"]
				}
			}
		}
	}
	var keys []string
	for k := range g {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	path := filepath.Join(*outDir, "soak-table.txt")
	out, err := os.Create(path)
	if err != nil {
		fail("soak table", "%v", err)
		return
	}
	defer out.Close()
	fmt.Fprintln(out, "slot:requested | requests | success% | p50_ms | p95_ms | p99_ms | stalls>2s | outage_ms | RSS_start/end/max_MiB | handles_start/end | CPU_min | stream_MiB")
	for _, k := range keys {
		a := g[k]
		rate := 0.
		if a.requests > 0 {
			rate = a.success * 100 / a.requests
		}
		fmt.Fprintf(out, "%s | %.0f | %.3f | %.3f | %.3f | %.3f | %.0f | %.0f | %.2f/%.2f/%.2f | %.0f/%.0f | %.3f | %.2f\n",
			k, a.requests, rate, cmpQuantile(a.lat, .5), cmpQuantile(a.lat, .95), cmpQuantile(a.lat, .99), a.stalls, a.outage, a.start/(1<<20), a.end/(1<<20), a.max/(1<<20), a.hs, a.he, a.cpu, a.bytes/(1<<20))
	}
	fmt.Fprintln(out, "Four alternating blocks per slot; process/adapter teardown between blocks is intentional. Resume creates a new session.")
	fmt.Fprintln(out, "Outages are sampled with 5-second HTTPS requests and 1-second status polling; sub-sample outages may be missed.")
	fmt.Fprintln(out, "See soak.jsonl for individual requests, checkpoints, PID changes, stream gaps and errors; not a zero-packet-leak proof.")
	_, _ = io.WriteString(out, "CPU minutes exclude exited-process CPU since its last sample; see resource sample interval.\n")
}
