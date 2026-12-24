package app

import (
	"testing"
	"time"
)

// simulate drives the policy for d with a traffic generator and counts probes.
func simulate(d time.Duration, tick time.Duration, rate func(t time.Duration) (up, down int64)) (probes int, first time.Duration) {
	t0 := time.Unix(1_000_000, 0)
	m := newMonitorPolicy(3*time.Minute, 45*time.Second, t0)
	var up, down int64
	first = -1
	for el := tick; el <= d; el += tick {
		u, dn := rate(el)
		up += u
		down += dn
		if due, _ := m.observe(t0.Add(el), up, down); due {
			probes++
			if first < 0 {
				first = el
			}
		}
	}
	return
}

func TestMonitorIdleIsCheap(t *testing.T) {
	n, _ := simulate(24*time.Hour, 5*time.Second, func(time.Duration) (int64, int64) { return 0, 0 })
	mb := float64(n*32) / 1024
	if n > 490 || mb > 16 {
		t.Fatalf("idle day: %d probes, %.1f MB", n, mb)
	}
	t.Logf("idle day: %d light probes, %.1f MB (was ~1920 x 128 KB = 240 MB)", n, mb)
}

func TestMonitorBigFlowSkipsProbes(t *testing.T) {
	// 2 MB/s download all day: the server proves itself, no probes at all.
	n, _ := simulate(24*time.Hour, 5*time.Second, func(time.Duration) (int64, int64) { return 20 << 10, 10 << 20 })
	if n != 0 {
		t.Fatalf("big flow: %d probes", n)
	}
}

func TestMonitorSmallTrafficKeeps45s(t *testing.T) {
	n, _ := simulate(time.Hour, 5*time.Second, func(time.Duration) (int64, int64) { return 2 << 10, 20 << 10 })
	if n < 75 || n > 81 {
		t.Fatalf("small traffic hour: %d probes, want ~80 (every 45 s)", n)
	}
	t.Logf("small traffic: %d probes/h, %.1f MB/day", n, float64(n*24*32)/1024)
}

func TestMonitorStallTriggersFast(t *testing.T) {
	// Big download for 2 minutes, then it freezes: requests keep going out, nothing comes back.
	_, first := simulate(10*time.Minute, 5*time.Second, func(el time.Duration) (int64, int64) {
		if el <= 2*time.Minute {
			return 10 << 10, 5 << 20
		}
		return 3 << 10, 0
	})
	if first < 2*time.Minute || first > 2*time.Minute+25*time.Second {
		t.Fatalf("freeze under load detected at %s, want within 25 s of 2m0s", first)
	}
	t.Logf("freeze under load: probe %s after it began", first-2*time.Minute)
}

func TestMonitorTrickleAfterFreezeStillProbed(t *testing.T) {
	// Each new connection gets <=16 KB then freezes: small downlink keeps coming, so the
	// stall rule does not fire, but the 45 s rule does.
	_, first := simulate(5*time.Minute, 5*time.Second, func(time.Duration) (int64, int64) { return 4 << 10, 16 << 10 })
	if first <= 0 || first > 50*time.Second {
		t.Fatalf("trickle: first probe at %s", first)
	}
}
