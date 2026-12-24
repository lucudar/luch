package prober

import (
	"sort"
	"strings"

	"luch/internal/model"
)

// Family is what DPI sees of a server: transport plus security (e.g. "tcp/reality",
// "xhttp/tls", "hysteria/tls"). Switching away from a frozen server prefers another family,
// because TSPU usually freezes a whole kind of traffic, not one address.
func Family(s model.Server) string {
	t := strings.ToLower(s.Transport)
	if t == "" {
		t = "tcp"
	}
	if t == "raw" {
		t = "tcp"
	}
	sec := strings.ToLower(s.Security)
	if sec == "" {
		sec = "none"
	}
	return t + "/" + sec
}

func stateRank(state string) int {
	switch state {
	case model.ProbeOK:
		return 0
	case model.ProbeSlow:
		return 1
	case model.ProbeUnknown, "":
		return 2
	case model.ProbeFrozen:
		return 3
	case model.ProbeBlocked:
		return 4
	default:
		return 5
	}
}

// LastResort reports servers that automatic choice takes only when nothing else works.
// Hysteria 1 is a trial protocol: its long transfers stalled with every client we tried, so
// it must not win a ranking on a short probe. A server chosen by hand is not affected.
func LastResort(s model.Server) bool { return strings.EqualFold(s.Protocol, "hysteria") }

// Usable reports whether a probe state means traffic goes through.
func Usable(state string) bool { return state == model.ProbeOK || state == model.ProbeSlow }

// Rank orders servers best first using their latest probes. Servers whose family appears in
// avoidFamilies go after every other usable server; LastResort servers go after every other
// server that is not known to fail; failed servers go last. Unsupported servers are dropped.
func Rank(servers []model.Server, probes map[string]model.Probe, avoidFamilies map[string]bool) []model.Server {
	out := make([]model.Server, 0, len(servers))
	for _, s := range servers {
		if s.Unsupported == "" {
			out = append(out, s)
		}
	}
	key := func(s model.Server) (int, int, int, int) {
		p := probes[s.ID]
		r := stateRank(p.State)
		avoid := 0
		if r < 3 && avoidFamilies[Family(s)] {
			avoid = 1
		}
		if r < 3 && LastResort(s) {
			avoid = 2
		}
		fb := p.FirstByteMs
		if fb == 0 {
			fb = 1 << 30
		}
		return r / 3, avoid, r, fb/250 - p.Kbps/500
	}
	sort.SliceStable(out, func(i, j int) bool {
		a1, a2, a3, a4 := key(out[i])
		b1, b2, b3, b4 := key(out[j])
		if a1 != b1 {
			return a1 < b1
		}
		if a2 != b2 {
			return a2 < b2
		}
		if a3 != b3 {
			return a3 < b3
		}
		return a4 < b4
	})
	return out
}
