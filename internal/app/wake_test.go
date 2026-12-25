package app

import (
	"testing"
	"time"
)

// A wake is seen from the system's count of time suspended even when the wall and the
// monotonic clock moved together (Windows: Go's monotonic clock counts time asleep) and
// the gap since the last tick was short (the tick fired right after the wake).
func TestWakeDetector(t *testing.T) {
	t0 := time.Now()
	w := newWakeDetector(t0, time.Minute, true)
	if w.observe(t0.Add(5*time.Second), time.Minute, true, 5*time.Second) {
		t.Fatal("ordinary tick seen as a wake")
	}
	if !w.observe(t0.Add(10*time.Second), time.Minute+2*time.Hour, true, 5*time.Second) {
		t.Fatal("two hours asleep (suspended count) not seen")
	}
	if w.observe(t0.Add(15*time.Second), time.Minute+2*time.Hour, true, 5*time.Second) {
		t.Fatal("the wake is reported again")
	}
	// No suspended count (other systems): a long gap still counts.
	w = newWakeDetector(t0, 0, false)
	if !w.observe(t0.Add(3*time.Minute), 0, false, 5*time.Second) {
		t.Fatal("a 3-minute gap without the suspended count not seen")
	}
	// The count appearing only now (first look failed) is not a wake by itself.
	w = newWakeDetector(t0, 0, false)
	if w.observe(t0.Add(5*time.Second), 10*time.Hour, true, 5*time.Second) {
		t.Fatal("first suspended count taken as a wake")
	}
}

// The real clock of this system answers and does not run backwards.
func TestSuspendedClockSane(t *testing.T) {
	a, ok := suspendedClock()
	if !ok {
		t.Skip("no suspended count on this system")
	}
	time.Sleep(20 * time.Millisecond)
	b, _ := suspendedClock()
	// The two system clocks are read one after the other: a few microseconds of jitter
	// either way is normal, a whole millisecond backwards is not.
	if a < -time.Millisecond || b < a-time.Millisecond {
		t.Fatalf("suspended count %v then %v", a, b)
	}
}
