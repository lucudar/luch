package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestCmpReadTornTail(t *testing.T) {
	rows, err := cmpRead(strings.NewReader("{\"slot\":1,\"engine\":\"xray\"}\n{\"slot\":"))
	if err != nil || len(rows) != 1 || rows[0].Slot != 1 {
		t.Fatalf("%+v %v", rows, err)
	}
	if _, err := cmpRead(strings.NewReader("broken\n{\"slot\":1}\n")); err == nil {
		t.Fatal("corruption in middle must not be accepted")
	}
}
