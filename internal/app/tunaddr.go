package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// tunNet is the TUN adapter's addressing for one connection: the adapter takes .1 of a /30
// (::1 of a /126) and the TUN's DNS server is the on-link peer .2 (::2), reachable only
// through the adapter.
//
// Up to 0.3.2 the subnet was always 172.19.0.0/30. A computer where that address is taken
// (Hyper-V/WSL/Docker "vEthernet" NAT networks pick random 172.16-31 subnets, other
// sing-box based clients default to 172.19.0.1) could not bring the TUN up at all: Xray
// stopped with "unable to set ips > The object already exists" and Luch waited 15 s for an
// adapter that never got its address. The subnet is now picked before each TUN connect.
type tunNet struct {
	addr4, addr6 netip.Prefix // the adapter's own address with its prefix length
}

func (t tunNet) dns4() netip.Addr { return t.addr4.Addr().Next() }
func (t tunNet) dns6() netip.Addr { return t.addr6.Addr().Next() }

// prefixes: the whole /30 and /126 (adapter and DNS peer).
func (t tunNet) prefixes() []netip.Prefix {
	return []netip.Prefix{t.addr4.Masked(), t.addr6.Masked()}
}

func (t tunNet) String() string { return t.addr4.Masked().String() + ", " + t.addr6.Masked().String() }

// TunCandidates4 and TunCandidates6 are the subnets the TUN may take, in order of
// preference; the first is what 0.3.2 always used. They are spread over different private
// ranges so one local network rarely covers two of them. cmd/wincheck reads them too.
var (
	TunCandidates4 = mustPrefixes("172.19.0.0/30", "10.215.73.0/30", "172.29.213.0/30", "192.168.211.252/30", "10.97.181.0/30")
	TunCandidates6 = mustPrefixes("fdfe:dcba:9876::/126", "fd7c:3a1e:5b20::/126", "fd51:9d4c:e2a7::/126")
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

// tunNetFrom: the adapter takes the first address of the block.
func tunNetFrom(p4, p6 netip.Prefix) tunNet {
	return tunNet{addr4: netip.PrefixFrom(p4.Masked().Addr().Next(), p4.Bits()), addr6: netip.PrefixFrom(p6.Masked().Addr().Next(), p6.Bits())}
}

func defaultTunNet() tunNet { return tunNetFrom(TunCandidates4[0], TunCandidates6[0]) }

// relevantNet: local networks and routes that make a TUN subnet unusable. Default routes
// and very wide ones (a /1 split default, a whole /8 of a VPN) cover every candidate; they
// are routing choices, not addresses in use, and the TUN's own more specific routes win.
func relevantNet(p netip.Prefix) bool {
	a := p.Addr()
	if !p.IsValid() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		return false
	}
	if a.Is4() {
		return p.Bits() >= 9
	}
	return p.Bits() >= 16
}

// pickTunNet returns, per family, the first candidate that overlaps none of the used
// networks; why lists what was skipped and because of which local network (private
// ranges only, not redacted). If every candidate is taken, the first is used and why says so.
func pickTunNet(used []netip.Prefix) (t tunNet, why []string) {
	pick := func(cands []netip.Prefix) netip.Prefix {
	next:
		for _, c := range cands {
			for _, u := range used {
				u = netip.PrefixFrom(u.Addr().Unmap(), u.Bits())
				if u.Addr().Is4() != c.Addr().Is4() || !relevantNet(u) {
					continue
				}
				if u.Masked().Overlaps(c) {
					why = append(why, fmt.Sprintf("%s занята (в системе есть %s)", c, u.Masked()))
					continue next
				}
			}
			return c
		}
		why = append(why, fmt.Sprintf("все подсети для TUN заняты, беру %s", cands[0]))
		return cands[0]
	}
	p4 := pick(TunCandidates4)
	p6 := pick(TunCandidates6)
	return tunNetFrom(p4, p6), why
}

// interfaceNets: the address prefixes of every interface except ours (a leftover Luch
// adapter from a crash is reused by the core, its address is not a conflict).
func interfaceNets(own string) []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ifc := range ifs {
		if strings.EqualFold(ifc.Name, own) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// usedNets: interface addresses plus the route table (routeNets, Windows only).
func usedNets(own string) []netip.Prefix {
	return append(interfaceNets(own), routeNets(own)...)
}

func (a *App) curTun() tunNet {
	a.tunMu.Lock()
	defer a.tunMu.Unlock()
	return a.tunNow
}

// chooseTun picks the TUN subnets for a new TUN connection and logs the choice. It runs
// once per Connect: restarts and switches within the connection keep the adapter's
// addresses, which the kill switch filters already know.
func (a *App) chooseTun() tunNet {
	t, why := pickTunNet(a.opt.UsedNets())
	a.tunMu.Lock()
	a.tunNow = t
	a.tunMu.Unlock()
	for _, w := range why {
		a.logf("app", "TUN: подсеть %s", w)
	}
	a.logf("app", "TUN: адрес адаптера %s, DNS %s (подсети %s)", t.addr4.Addr(), t.dns4(), t)
	return t
}

// withTunNet puts the TUN addressing into the core config: the "gateway" and "dns" of its
// tun inbound(s), nothing else (the same addresses may appear in the person's own rules).
// A config without a tun inbound, or not JSON (engine tests), is returned unchanged.
func withTunNet(cfg []byte, t tunNet) ([]byte, error) {
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(cfg))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return cfg, nil
	}
	ins, _ := m["inbounds"].([]any)
	changed := false
	for _, in := range ins {
		ib, _ := in.(map[string]any)
		if ib == nil || ib["protocol"] != "tun" {
			continue
		}
		set, _ := ib["settings"].(map[string]any)
		if set == nil {
			return nil, errors.New("в конфиге ядра у TUN нет настроек")
		}
		set["gateway"] = []string{t.addr4.String(), t.addr6.String()}
		if old, ok := set["dns"].([]any); ok && len(old) == 1 {
			set["dns"] = []string{t.dns4().String()}
		} else {
			set["dns"] = []string{t.dns4().String(), t.dns6().String()}
		}
		changed = true
	}
	if !changed {
		return cfg, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// errCoreDied: the core stopped while the TUN was being checked. Its own words are the
// reason (e.g. "unable to set ips > The object already exists"), not the 15 s timeout.
type errCoreDied struct{ err error }

func (e errCoreDied) Error() string {
	if e.err == nil {
		return "ядро остановилось во время проверки TUN"
	}
	return "ядро остановилось во время проверки TUN: " + e.err.Error()
}
func (e errCoreDied) Unwrap() error { return e.err }

// checkTun runs the TUN check, cut short the moment the connection's core (or sing-box
// behind it) stops.
func (a *App) checkTun(ctx context.Context, c *connection) error {
	c.mu.Lock()
	inst, sb := c.inst, c.sb
	c.mu.Unlock()
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var died chan struct{}
	if inst != nil {
		var sbDone <-chan struct{} // nil: never
		if sb != nil && sb.inst != nil {
			sbDone = sb.inst.Done()
		}
		died = make(chan struct{})
		go func() {
			select {
			case <-inst.Done():
			case <-sbDone:
			case <-cctx.Done():
				return
			}
			close(died)
			cancel()
		}()
	}
	err := a.opt.TunCheck(cctx, a.opt.TunCheckTimeout)
	if died != nil {
		cancel()
		select {
		case <-died:
			var cerr error
			select {
			case <-inst.Done():
				cerr = inst.Err()
			default:
			}
			if sb != nil && sb.inst != nil {
				select {
				case <-sb.inst.Done():
					cerr = fmt.Errorf("sing-box: %w", sb.inst.Err())
				default:
				}
			}
			return errCoreDied{cerr}
		default:
		}
	}
	return err
}
