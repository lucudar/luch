package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
