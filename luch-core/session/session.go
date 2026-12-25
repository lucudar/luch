// Package session is the heart of luch-core: one Xray instance for a whole VPN session.
//
// Start builds and starts it from the first config (the TUN adapter, DNS and inbounds are
// created here, once). Apply takes the next config the app builds (another server, other
// routes, fragmentation on/off) and changes the running instance in place: outbound
// handlers whose JSON changed are replaced under their tags in one step, routing rules are
// reloaded, handlers that are no longer used are removed. Unchanged handlers (direct,
// block, DNS) keep their flows, so a server switch does not cut direct connections, and
// the TUN adapter, its routes, DNS and the process stay as they are.
//
// What cannot change in place (inbounds and so the TUN, DNS, log, policy, stats, api,
// fakedns, routing domain strategy) makes Apply return ErrRestart with the reason: the app
// then restarts the process, as it did for every change up to 0.3.4.
package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ob "github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	routingsession "github.com/xtls/xray-core/app/router/session"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	xsession "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/tun"
)

// ErrRestart: the change needs a new instance (and so a new process and TUN adapter).
type ErrRestart struct{ Reason string }

func (e *ErrRestart) Error() string { return "нужен перезапуск ядра: " + e.Reason }

// Result describes one Apply.
type Result struct {
	Replaced []string      // outbound tags replaced or added
	Removed  []string      // outbound tags removed
	Took     time.Duration // from the call to the new handlers in use
}

// Session is one running instance. Its methods may be called from any goroutine.
type Session struct {
	mu    sync.Mutex
	inst  *core.Instance
	cur   parsed
	raw   []byte // the config in use
	asset string
	// recheck: the background passes over live flows after an Apply (tests wait on it)
	recheck sync.WaitGroup
	// live: what routing callbacks from the data path read (udpRoute), published under mu
	// but read without it. Close/Apply/Renew hold mu while flows close, and closing a flow
	// waits for the TUN's UDP handler: a callback that took mu would deadlock with them.
	live atomic.Pointer[liveRoute]
}

type liveRoute struct {
	inst   *core.Instance
	tunTag string
	def    string
}

func (s *Session) publish() {
	if s.inst == nil {
		s.live.Store(nil)
		return
	}
	s.live.Store(&liveRoute{inst: s.inst, tunTag: s.cur.tunTag, def: s.cur.defaultTag()})
}

// parsed is a config split into what Apply compares.
type parsed struct {
	fixed     map[string]string // canonical JSON of the sections that need a restart to change
	outbounds map[string]string // tag -> canonical JSON
	untagged  string            // canonical JSON of untagged outbounds, in order
	order     []string          // outbound tags in config order
	tunTag    string            // tag of the TUN inbound, "" without one
}

// udpRoute names where routing sends a UDP packet from the TUN (see tun.SetUDPRoute): a
// flow from one local port is shared (full-cone) only by destinations routed the same way.
// Sniffing is not applied here (no payload yet); a destination whose route depends on a
// sniffed domain is judged by its address, which errs to a separate flow or to the same
// outbound the address rules give.
//
// It takes no lock of the session (see Session.live).
func (s *Session) udpRoute(src, dst xnet.Destination) string {
	l := s.live.Load()
	if l == nil || l.inst.Router == nil {
		if l == nil {
			return ""
		}
		return l.def
	}
	inst, tag, def := l.inst, l.tunTag, l.def
	ctx := xsession.ContextWithInbound(context.Background(), &xsession.Inbound{Name: "tun", Tag: tag, Source: src})
	ctx = xsession.ContextWithOutbounds(ctx, []*xsession.Outbound{{Target: dst, OriginalTarget: dst}})
	r, err := inst.Router.PickRoute(routingsession.AsRoutingContext(ctx))
	if err != nil {
		return def // no rule matched: the default handler
	}
	if b := r.GetOutboundGroupTags(); len(b) > 0 {
		return strings.Join(b, ",") + ">" + r.GetOutboundTag()
	}
	return r.GetOutboundTag()
}

// Build validates a config the way Start and Apply would read it, without running it.
func Build(cfg []byte, assetDir string) (*core.Config, error) {
	if err := setAssetDir(assetDir); err != nil {
		return nil, err
	}
	return core.LoadConfig("json", bytes.NewReader(cfg))
}

// Start builds the instance from cfg and starts it (the TUN adapter is created here).
func Start(cfg []byte, assetDir string) (*Session, error) {
	p, err := split(cfg)
	if err != nil {
		return nil, err
	}
	c, err := Build(cfg, assetDir)
	if err != nil {
		return nil, err
	}
	inst, err := core.New(c)
	if err != nil {
		return nil, err
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, err
	}
	// The TUN has its address now: per-app rules must see it as this computer's.
	xnet.ResetLocalIPCache()
	installTee()
	ss := &Session{inst: inst, cur: p, raw: append([]byte(nil), cfg...), asset: assetDir}
	ss.publish()
	if p.tunTag != "" {
		tun.SetUDPRoute(ss.udpRoute)
	}
	return ss, nil
}

// Close stops the instance (the TUN adapter goes with it).
func (s *Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inst == nil {
		return nil
	}
	tun.SetUDPRoute(nil)
	inst := s.inst
	s.inst = nil
	s.publish()
	return inst.Close()
}

// Apply changes the running instance to cfg in place, or returns *ErrRestart (nothing
// changed) when cfg differs in what cannot change in place. A config that does not build
// returns its error and leaves the running one as it is.
func (s *Session) Apply(cfg []byte, assetDir string) (Result, error) {
	t0 := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inst == nil {
		return Result{}, errors.New("ядро остановлено")
	}
	next, err := split(cfg)
	if err != nil {
		return Result{}, err
	}
	if why := s.cur.restartReason(next); why != "" {
		return Result{}, &ErrRestart{Reason: why}
	}
	c, err := Build(cfg, assetDir)
	if err != nil {
		return Result{}, err
	}
	var rc *router.Config
	for _, m := range c.App {
		v, err := m.GetInstance()
		if err != nil {
			return Result{}, err
		}
		if r, ok := v.(*router.Config); ok {
			rc = r
		}
	}
	if rc == nil {
		rc = &router.Config{}
	}
	var res Result
	var put []ob.Handler
	closeAll := func(hs []ob.Handler) {
		for _, h := range hs {
			_ = h.Close()
		}
	}
	for _, oc := range c.Outbound {
		if oc.Tag == "" || s.cur.outbounds[oc.Tag] == next.outbounds[oc.Tag] {
			continue
		}
		h, err := outbound.NewHandler(s.inst.Ctx, oc, s.inst.Policy, s.inst.Stats, core.NewOutboundProxy)
		if err != nil {
			closeAll(put)
			return Result{}, fmt.Errorf("outbound %s: %w", oc.Tag, err)
		}
		put = append(put, h)
		res.Replaced = append(res.Replaced, oc.Tag)
	}
	for tag := range s.cur.outbounds {
		if _, ok := next.outbounds[tag]; !ok {
			res.Removed = append(res.Removed, tag)
		}
	}
	sort.Strings(res.Removed)
	def := ""
	if len(next.order) > 0 {
		def = next.order[0]
	}
	// 1) new handlers in (a superset of tags: old rules and new rules both find theirs),
	// 2) the new rules, 3) unused tags out, 4) old handlers closed, which aborts their flows.
	old, err := s.inst.Outbound.ReplaceHandlers(put, nil, def)
	if err != nil {
		closeAll(put)
		return Result{}, err
	}
	if err := s.inst.Router.ReloadRules(rc, false); err != nil {
		// Put the old handlers back and take out the tags this Apply added; the new
		// handlers never carried a flow the old rules chose. All of them are closed.
		var added []string
		for _, h := range put {
			if _, had := s.cur.outbounds[h.Tag()]; !had {
				added = append(added, h.Tag())
			}
		}
		back, _ := s.inst.Outbound.ReplaceHandlers(old, added, s.cur.defaultTag())
		closeAll(back)
		return Result{}, fmt.Errorf("правила маршрутизации: %w", err)
	}
	gone, err := s.inst.Outbound.ReplaceHandlers(nil, res.Removed, "")
	if err != nil {
		return Result{}, err
	}
	res.Took = time.Since(t0)
	s.cur = next
	s.raw, s.asset = append([]byte(nil), cfg...), assetDir
	s.publish()
	xnet.ResetLocalIPCache()
	// New UDP destinations no longer join flows opened under the previous rules, and
	// those already carried are routed again on their next packet.
	tun.NextUDPGeneration()
	go closeAll(append(old, gone...))
	// Live flows (TCP and UDP, every inbound) whose route the new rules change are closed:
	// one that went direct must not keep going past the VPN once its rule says "through
	// the VPN" or "block". Flows whose route stays (direct to direct) keep running.
	s.recheck.Add(1)
	go func() { defer s.recheck.Done(); closeRerouted(s.live.Load()) }()
	return res, nil
}

// Renew starts a new generation of connections after the network changed or the computer
// woke up: every outbound handler is replaced by a fresh one with the same config, which
// closes the old pools (mux, XHTTP, QUIC/Hysteria sessions) and their flows, so nothing
// waits on connections of the old network. The TUN adapter, DNS, inbounds and our filters
// stay; nothing is torn down for routing-table noise (the app decides when to call it).
func (s *Session) Renew() (Result, error) {
	t0 := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inst == nil {
		return Result{}, errors.New("ядро остановлено")
	}
	c, err := Build(s.raw, s.asset)
	if err != nil {
		return Result{}, err
	}
	var put []ob.Handler
	var res Result
	for _, oc := range c.Outbound {
		if oc.Tag == "" {
			continue
		}
		h, err := outbound.NewHandler(s.inst.Ctx, oc, s.inst.Policy, s.inst.Stats, core.NewOutboundProxy)
		if err != nil {
			for _, p := range put {
				_ = p.Close()
			}
			return Result{}, fmt.Errorf("outbound %s: %w", oc.Tag, err)
		}
		put = append(put, h)
		res.Replaced = append(res.Replaced, oc.Tag)
	}
	old, err := s.inst.Outbound.ReplaceHandlers(put, nil, s.cur.defaultTag())
	if err != nil {
		for _, p := range put {
			_ = p.Close()
		}
		return Result{}, err
	}
	xnet.ResetLocalIPCache()
	tun.NextUDPGeneration()
	health.renews.Add(1)
	res.Took = time.Since(t0)
	go func() {
		for _, h := range old {
			_ = h.Close()
		}
	}()
	return res, nil
}

func (p parsed) defaultTag() string {
	if len(p.order) == 0 {
		return ""
	}
	return p.order[0]
}

// restartReason names what differs between p and next that Apply cannot change, "" if
// nothing.
func (p parsed) restartReason(next parsed) string {
	var diff []string
	for k := range union(p.fixed, next.fixed) {
		if p.fixed[k] != next.fixed[k] {
			diff = append(diff, k)
		}
	}
	if p.untagged != next.untagged {
		diff = append(diff, "outbounds without a tag")
	}
	if len(next.order) == 0 {
		diff = append(diff, "no outbounds")
	}
	sort.Strings(diff)
	return strings.Join(diff, ", ")
}

func union(a, b map[string]string) map[string]bool {
	u := map[string]bool{}
	for k := range a {
		u[k] = true
	}
	for k := range b {
		u[k] = true
	}
	return u
}

// split parses cfg into the parts Apply compares. Sections other than outbounds and
// routing rules/balancers are compared whole.
func split(cfg []byte) (parsed, error) {
	var top map[string]any
	if err := json.Unmarshal(cfg, &top); err != nil {
		return parsed{}, fmt.Errorf("конфиг не читается: %w", err)
	}
	p := parsed{fixed: map[string]string{}, outbounds: map[string]string{}}
	var untagged []any
	for k, v := range top {
		switch k {
		case "inbounds":
			p.fixed[k] = canon(v)
			list, _ := v.([]any)
			for _, in := range list {
				m, _ := in.(map[string]any)
				if m["protocol"] == "tun" {
					p.tunTag, _ = m["tag"].(string)
				}
			}
		case "outbounds":
			list, _ := v.([]any)
			for _, o := range list {
				m, _ := o.(map[string]any)
				tag, _ := m["tag"].(string)
				if tag == "" {
					untagged = append(untagged, o)
					p.order = append(p.order, "")
					continue
				}
				if _, dup := p.outbounds[tag]; dup {
					return parsed{}, fmt.Errorf("два outbound с тегом %q", tag)
				}
				p.outbounds[tag] = canon(o)
				p.order = append(p.order, tag)
			}
		case "routing":
			m, _ := v.(map[string]any)
			rest := map[string]any{}
			for rk, rv := range m {
				if rk != "rules" && rk != "balancers" {
					rest[rk] = rv
				}
			}
			p.fixed["routing (domainStrategy etc.)"] = canon(rest)
		default:
			p.fixed[k] = canon(v)
		}
	}
	p.untagged = canon(untagged)
	if len(p.order) > 0 && p.order[0] == "" {
		// The default handler has no tag: it cannot be replaced by tag.
		p.fixed["first outbound without a tag"] = "yes"
	}
	return p, nil
}

func canon(v any) string {
	b, _ := json.Marshal(v) // map keys sorted: same content gives the same text
	return string(b)
}

// setAssetDir points Xray at the geo databases (geoip.dat, geosite.dat) for what is built
// next; rules read them when they are built.
func setAssetDir(dir string) error {
	if dir == "" {
		return nil
	}
	if os.Getenv("XRAY_LOCATION_ASSET") == dir {
		return nil
	}
	if err := os.Setenv("XRAY_LOCATION_ASSET", dir); err != nil {
		return err
	}
	return platform.ReloadEnvSettings()
}

var _ = reflect.DeepEqual
