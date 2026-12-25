package session

import (
	"slices"

	"github.com/xtls/xray-core/app/dispatcher"
	routingsession "github.com/xtls/xray-core/app/router/session"
)

// closeRerouted routes every live flow again under the rules in use and closes the flows
// the rules now send to another outbound (a flow that went direct and now has to go through
// the VPN or be blocked, or the other way). A flow whose rule names a balancer that still
// contains its outbound keeps running. Counted in Stats (Rerouted).
func closeRerouted(l *liveRoute) int {
	if l == nil || l.inst.Router == nil {
		return 0
	}
	n := 0
	for _, f := range dispatcher.LiveFlows() {
		want := l.def
		if r, err := l.inst.Router.PickRoute(routingsession.AsRoutingContext(f.RoutingContext())); err == nil {
			want = r.GetOutboundTag()
			if g := r.GetOutboundGroupTags(); len(g) > 0 && slices.Contains(g, f.Tag) {
				continue
			}
		}
		if want != f.Tag {
			f.Close()
			n++
		}
	}
	health.rerouted.Add(int64(n))
	return n
}
