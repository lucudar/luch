package main

import (
	"math"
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

func TestCmpReadTornTail(t *testing.T) {
	rows, err := cmpRead(strings.NewReader("{\"slot\":1,\"engine\":\"xray\"}\n{\"slot\":"))
	if err != nil || len(rows) != 1 || rows[0].Slot != 1 {
		t.Fatalf("%+v %v", rows, err)
	}
	if _, err := cmpRead(strings.NewReader("broken\n{\"slot\":1}\n")); err == nil {
		t.Fatal("corruption in middle must not be accepted")
	}
}
