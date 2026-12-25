package main

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCmpCanaryWindowUsesCaptureTime(t *testing.T) {
	// Receiver arrival order may differ from packet capture order. A queued
	// stable-proxy packet before the click must not become a TUN leak, while
	// packets genuinely captured after the click must remain failures.
	samples := []cmpCanary{{99, 6}, {101, 17}, {100, 6}, {120, 17}, {119, 6}, {110, 1}}
	tcp, udp := cmpCanaryWindow(samples, 100, 120)
	if tcp != 2 || udp != 1 {
		t.Fatalf("got TCP=%d UDP=%d", tcp, udp)
	}
	tcp, udp = cmpCanaryWindow(samples, 120, 121)
	if tcp != 0 || udp != 1 {
		t.Fatalf("half-open neighboring window: TCP=%d UDP=%d", tcp, udp)
	}
}

func TestCmpMarkerMillisecondIsStrict(t *testing.T) {
	// Marker received 0.75ms into a wall-clock millisecond, QPC at 10MHz.
	boundary := cmpMillisecondQPC(100000, 10000000, time.Unix(0, 123750000))
	if boundary != 92500 {
		t.Fatal(boundary)
	}
	tcp, udp := cmpCanaryWindow([]cmpCanary{{92499, 6}, {92500, 17}, {99999, 6}}, boundary, 110000)
	if tcp != 1 || udp != 1 {
		t.Fatalf("same-ms packets must be strict: TCP=%d UDP=%d", tcp, udp)
	}
}

func TestCmpQuantile(t *testing.T) {
	v := []float64{9, 1, 5, 3}
	if got := cmpQuantile(v, .5); got != 4 {
		t.Fatal(got)
	}
	if got := cmpQuantile(v, .9); math.Abs(got-7.8) > 1e-8 {
		t.Fatal(got)
	}
	if v[0] != 9 || !math.IsNaN(cmpQuantile(nil, .5)) {
		t.Fatal("mutated input or invalid empty quantile")
	}
}

func TestCmpRecoveryAndSummary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "samples.jsonl")
	sample := "{\"step\":\"soak\",\"slot\":1,\"engine\":\"xray\",\"values\":{\"latency_ms\":3}}\n"
	if err := os.WriteFile(path, []byte(sample+"{\"slot\":"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmpRecover(path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != sample {
		t.Fatalf("bad recovery %q", b)
	}
	out := path + ".txt"
	if err := cmpSummary(path, out); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(out)
	if !strings.Contains(string(b), "slot1:xray | 3.000 | 3.000 | 3.000 | 3.000 | 1") {
		t.Fatalf("wrong summary: %s", b)
	}
	if err := os.WriteFile(path, []byte("broken\n"+sample), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmpRecover(path); err == nil {
		t.Fatal("must not discard complete corrupt rows")
	}
}

func TestCmpReadRejectsCorruptFinalRecord(t *testing.T) {
	for _, tail := range []string{"{\"slot\":", "broken\n"} {
		rows, err := cmpRead(strings.NewReader("{\"slot\":1,\"engine\":\"xray\"}\n" + tail))
		if err == nil || len(rows) != 1 || rows[0].Slot != 1 {
			t.Fatalf("tail %q: %+v %v", tail, rows, err)
		}
	}
	if _, err := cmpRead(strings.NewReader("broken\n{\"slot\":1}\n")); err == nil {
		t.Fatal("corruption in middle must not be accepted")
	}
}

func TestCmpIncompleteBlockIsNotResumedAsComplete(t *testing.T) {
	for _, tc := range []struct {
		name         string
		elapsed      time.Duration
		failed, want bool
	}{
		{"full block", time.Minute, false, true},
		{"short block", 59 * time.Second, false, false},
		{"switch failure", time.Minute, true, false},
		{"route or safety failure at end", 61 * time.Second, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cmpBlockComplete(tc.elapsed, time.Minute, tc.failed); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCmpResumeRetriesFailedBlock(t *testing.T) {
	rows := []cmpSample{
		{Slot: 1, Round: 1, Operation: "checkpoint", Values: map[string]float64{"elapsed_seconds": 30}},
		{Slot: 2, Round: 1, Operation: "block_complete", Values: map[string]float64{"elapsed_seconds": 60}},
	}
	elapsed, done := cmpResume(rows, 1, 1)
	if elapsed != 30*time.Second || done {
		t.Fatalf("%s complete=%v", elapsed, done)
	}
	rows = append(rows, cmpSample{Slot: 1, Round: 1, Operation: "block_interrupted", Values: map[string]float64{"elapsed_seconds": 60}})
	if elapsed, done = cmpResume(rows, 1, 1); elapsed != 0 || done {
		t.Fatalf("failed block must be retried, got %s complete=%v", elapsed, done)
	}
	rows = append(rows, cmpSample{Slot: 1, Round: 1, Operation: "block_complete", Values: map[string]float64{"elapsed_seconds": 60}})
	if elapsed, done = cmpResume(rows, 1, 1); elapsed != time.Minute || !done {
		t.Fatalf("successful retry: %s complete=%v", elapsed, done)
	}
}

func TestCmpEngineErrorsExcludeExpectedWarnings(t *testing.T) {
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"[Warning] common/errors: This feature is deprecated", false},
		{"Failed to find matching adapter name: Element not found.", false},
		{"[Info] transport: accepted tcp:1.2.3.4:443", false},
		{"[Error] proxy/tun: reader failed", true},
		{"[app] ошибка: подключение не удалось", true},
		{`{"level": "error", "message": "connection failed"}`, true},
		{"fatal error: concurrent map writes", true},
	} {
		if got := cmpEngineError(tc.line); got != tc.want {
			t.Fatalf("%q: got %v", tc.line, got)
		}
	}
}

func TestCmpTunDisappearanceClassification(t *testing.T) {
	if !cmpTunDisappeared(errors.New("TUN после перезапуска: адаптер TUN пропал во время проверки")) {
		t.Fatal("lost probe must be counted")
	}
	if cmpTunDisappeared(nil) || cmpTunDisappeared(errors.New("DNS через TUN не отвечает")) {
		t.Fatal("do not relabel unrelated failures as missing adapters")
	}
}

func TestCmpOutcomeTableKeepsFailedRestarts(t *testing.T) {
	rows := []cmpSample{
		{Slot: 1, Engine: "xray", Operation: "forced_restart", Before: &cmpIdentity{}, Values: map[string]float64{"process_changed": 1, "on_ms": 42}},
		{Slot: 1, Engine: "xray", Operation: "forced_restart", Before: &cmpIdentity{}, Error: "адаптер TUN пропал во время проверки"},
		{Slot: 1, Engine: "xray", Operation: "forced_restart_flows", Values: map[string]float64{"udp_lost": 5}},
	}
	table := cmpOutcomeTable(rows)
	if !strings.Contains(table, "slot1:xray/ks=false/forced_restart | 2 | 1 | 1 | 1 | 0 | 42.000 | 42.000") {
		t.Fatal(table)
	}
}
