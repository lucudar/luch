package app

import (
	"context"
	"testing"
	"time"

	"luch/internal/model"
)

// The hard permit for all traffic from the TUN's addresses follows the kill switch: off,
// only DNS gets it; on, every connection does (tunreauth on Windows: Xray's "block all"
// aborted TCP downloads through the TUN otherwise).
func TestPermitTunAllFollowsKillSwitch(t *testing.T) {
	rc := &recCore{x: xrayForTest(t)}
	a, opts, _, id := newSubnetApp(t, rc, nil, func(context.Context, time.Duration) error { return nil }, 2*time.Second)
	for _, ks := range []bool{false, true, false} {
		s := a.GetSettings()
		s.KillSwitch = ks
		if err := a.SaveSettings(s); err != nil {
			t.Fatal(err)
		}
		if err := a.Connect(id); err != nil {
			t.Fatal(err)
		}
		if st := a.GetStatus(); st.State != model.StateOn {
			t.Fatalf("kill switch %v: status %+v", ks, st)
		}
		if opts.PermitTunAll != ks {
			t.Fatalf("kill switch %v: PermitTunAll %v", ks, opts.PermitTunAll)
		}
		if err := a.Disconnect(); err != nil {
			t.Fatal(err)
		}
	}
}
