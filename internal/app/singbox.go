package app

import (
	"context"
	"errors"
	"fmt"
	"luch/internal/xrayconf"
	"net"
	"net/netip"
	"sync"
	"time"

	"luch/internal/core"
	"luch/internal/model"
	"luch/internal/prober"
	"luch/internal/singconf"
)

// Servers with Server.Core == "singbox" run through the second core: sing-box listens on a
// password-protected loopback SOCKS and Xray's proxy outbound points there (singconf.Bridge).
// Xray keeps TUN, routing and counters. The core is chosen by Server.Core only, never by the
// protocol.

func isSingbox(s model.Server) bool { return s.Core == model.CoreSingbox }

// resolver keeps server addresses resolved before TUN takes over DNS. sing-box cannot ask
// DNS itself while Xray's WFP filter closes port 53 to every program but xray.exe. And Xray
// in TUN mode looks server names up with Go's own resolver (resolveOnOwn in its
// tun_windows.go): the physical adapter's DNS servers one after another, 5 s each, no cache,
// for every new connection to the server. One dead DNS server in the list costs 5 s per
// connection. So Luch finds the address once, through the system resolver (which fails over
// between DNS servers itself and caches), and gives the core the IP (BuildInput.ServerIP).
type resolver struct {
	mu    sync.Mutex
	cache map[string]resolved // host -> address
	netID string              // network the cache belongs to
	// lookupFn replaces the system resolver in tests (setLookup).
	lookupFn func(ctx context.Context, host string) ([]netip.Addr, error)
}

type resolved struct {
	ip   string
	at   time.Time     // when it was found
	took time.Duration // how long the lookup took
	// stale: older than resolveTTL or a connection with it failed. A stale address is
	// looked up again first and used only if that fails (a frozen tunnel or the kill switch
	// can leave no working DNS exactly when a switch needs the address).
	stale bool
	// retried: when a new lookup of a stale address last failed; for staleRetry the old
	// address is given at once (warmServers and serverIPs ask for the same name in a row).
	retried time.Time
}

const staleRetry = 10 * time.Second

// resolveTTL: after this a found address is looked up again (kept as a fallback). Only
// another network drops it.
const resolveTTL = 30 * time.Minute

// staleLookup: how long a new lookup may take when a previous address is at hand.
const staleLookup = 1500 * time.Millisecond

var fakeDNS4 = netip.MustParsePrefix("198.18.0.0/15")

func knownNet(id string) bool { return id != "" && id != "unknown" }

// current: the network the cache belongs to.
func (r *resolver) current() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.netID
}

func (r *resolver) setLookup(fn func(ctx context.Context, host string) ([]netip.Addr, error)) {
	r.mu.Lock()
	r.lookupFn = fn
	r.mu.Unlock()
}

// get: the cached address and whether it is still fresh.
func (r *resolver) get(host string) (v resolved, fresh, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok = r.cache[host]
	return v, ok && !v.stale && time.Since(v.at) <= resolveTTL, ok
}

// network drops every address when the network changed (true: it did). An unknown network
// (no adapter for a moment) changes nothing.
func (r *resolver) network(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !knownNet(id) {
		return false
	}
	if r.netID != id {
		r.cache = nil
		r.netID = id
		return true
	}
	return false
}

// forget marks hosts stale after a failed connection (the address may have changed): the
// next connection looks them up again, and falls back to this address if that fails.
func (r *resolver) forget(hosts ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range hosts {
		if v, ok := r.cache[h]; ok {
			v.stale, v.retried = true, time.Time{}
			r.cache[h] = v
		}
	}
}

// lookup returns an IP for host: literal, cached, or resolved now (a FakeDNS answer from our
// own TUN does not count).
func (r *resolver) lookup(ctx context.Context, host string) (string, error) {
	v, _, err := r.lookupInfo(ctx, host)
	return v.ip, err
}

// lookupInfo also says whether the address came from the cache (v.stale: the new lookup
// failed and the previous address is used; v.took is then that failed lookup's time).
func (r *resolver) lookupInfo(ctx context.Context, host string) (resolved, bool, error) {
	return r.lookupOn(ctx, host, r.current())
}

// lookupOn: a lookup made for network netID writes to the cache only if the cache still
// belongs to that network when the answer comes (a search from the previous network, or
// from an unknown one, never touches it).
func (r *resolver) lookupOn(ctx context.Context, host, netID string) (resolved, bool, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return resolved{ip: ip.Unmap().String()}, false, nil
	}
	old, fresh, have := r.get(host)
	if fresh {
		return old, true, nil
	}
	if have && old.stale && !old.retried.IsZero() && time.Since(old.retried) < staleRetry {
		old.took = 0
		return old, true, nil
	}
	limit := 4 * time.Second
	if have {
		limit = staleLookup
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	r.mu.Lock()
	look := r.lookupFn
	r.mu.Unlock()
	if look == nil {
		look = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	t0 := time.Now()
	addrs, err := look(ctx, host)
	took := time.Since(t0)
	var pick netip.Addr
	if err == nil {
		for _, a := range addrs {
			a = a.Unmap()
			if fakeDNS4.Contains(a) || a.IsLoopback() || a.IsUnspecified() {
				continue
			}
			if !pick.IsValid() || (a.Is4() && !pick.Is4()) {
				pick = a // prefer IPv4: IPv6 often has no route outside the tunnel
			}
		}
	}
	if !pick.IsValid() {
		if have {
			old.stale, old.retried = true, time.Now()
			r.mu.Lock()
			if cur, ok := r.cache[host]; ok && cur.at.Equal(old.at) && r.netID == netID {
				cur.stale, cur.retried = true, old.retried
				r.cache[host] = cur
			}
			r.mu.Unlock()
			old.took = took
			return old, true, nil
		}
		if err != nil {
			return resolved{took: took}, false, fmt.Errorf("не удалось узнать адрес сервера %s: %w", host, err)
		}
		return resolved{took: took}, false, errors.New("не удалось узнать настоящий адрес сервера " + host)
	}
	v := resolved{ip: pick.String(), at: time.Now(), took: took}
	r.mu.Lock()
	if r.netID == netID && knownNet(netID) {
		if r.cache == nil {
			r.cache = map[string]resolved{}
		}
		r.cache[host] = v
	}
	r.mu.Unlock()
	return v, false, nil
}

// warm resolves the given hosts at once, in parallel, for at most limit, for network netID.
func (r *resolver) warm(ctx context.Context, hosts []string, limit time.Duration, netID string) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			_, _, _ = r.lookupOn(ctx, h, netID)
		}(h)
	}
	wg.Wait()
}

// serverHosts: the names a core looks up for this server (its address and, for XHTTP with a
// separate download server, that one too), no IP literals.
var serverHosts = func(s model.Server) []string {
	if s.Core == model.CoreXray || s.Core == "" {
		return xrayconf.DialHosts(s)
	}
	if s.Address == "" {
		return nil
	}
	if _, err := netip.ParseAddr(s.Address); err == nil {
		return nil
	}
	return []string{s.Address}
}

func (a *App) dialHosts(s model.Server) []string { return serverHosts(s) }

// warmServers, before TUN starts, finds the addresses the connection needs now: the chosen
// server's names, or in auto mode those of the best-ranked candidates. At most 3 s. The
// other servers are looked up in the background (warmAll: at startup, after a subscription
// update or a pasted link, and here on another network), so a long subscription costs the
// connection nothing even when every lookup waits on a dead first DNS server.
func (a *App) warmServers(ctx context.Context, serverID string) {
	netID := a.opt.NetworkID()
	changed := a.resolve.network(netID)
	var need []model.Server
	if serverID != "" {
		if s, err := a.serverByID(serverID); err == nil {
			need = append(need, s)
		}
	} else {
		all := filterServers(a.servers(""), func(s model.Server) bool { return s.Unsupported == "" })
		if len(all) > 0 {
			ranked := prober.Rank(all, a.lastProbes(), nil)
			need = ranked[:min(3, len(ranked))]
		}
	}
	hosts := hostsOf(need, 16)
	t0 := time.Now()
	a.resolve.warm(ctx, hosts, 3*time.Second, a.resolve.current())
	if len(hosts) > 0 {
		a.logf("app", "адрес сервера для подключения найден заранее: имён %d, %d мс", len(hosts), time.Since(t0).Milliseconds())
	}
	if changed {
		a.warmAll("в новой сети")
	}
}

// hostsOf: the distinct dial names of servers, at most max.
func hostsOf(servers []model.Server, max int) []string {
	seen := map[string]bool{}
	var hosts []string
	for _, s := range servers {
		if s.Unsupported != "" {
			continue
		}
		for _, h := range serverHosts(s) {
			if !seen[h] && len(hosts) < max {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	return hosts
}

// warmAll looks up the names of every server (at most 200) in the background, so that a
// switch later, under TUN or the kill switch, has them at hand. Never waited on by Connect.
func (a *App) warmAll(why string) {
	netID := a.opt.NetworkID()
	ctx := a.bg
	if ctx == nil || !knownNet(netID) {
		return
	}
	a.resolve.network(netID)
	a.warmWG.Add(1)
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer a.warmWG.Done()
		a.warmMu.Lock()
		defer a.warmMu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if a.resolve.current() != netID {
			return // queued on the previous network: its answers belong nowhere now
		}
		hosts := hostsOf(a.servers(""), 200)
		if len(hosts) == 0 {
			return
		}
		t0 := time.Now()
		a.resolve.warm(ctx, hosts, time.Minute, netID)
		found := 0
		for _, h := range hosts {
			if _, fresh, _ := a.resolve.get(h); fresh {
				found++
			}
		}
		a.logf("app", "адреса серверов найдены заранее (%s): %d из %d, %d мс", why, found, len(hosts), time.Since(t0).Milliseconds())
	}()
}

// serverIPs, in TUN mode, gives the core the addresses of an Xray server's names, so that it
// never has to look them up itself. A name not found stays a name (the core looks it up as
// before). The log says how the address is given and how long the lookup took, never the
// address itself.
func (a *App) serverIPs(ctx context.Context, server model.Server) (string, map[string]string) {
	hosts := a.dialHosts(server)
	if len(hosts) == 0 {
		a.logf("app", "адрес сервера задан IP: имя искать не нужно")
		return "", nil
	}
	ips := map[string]string{}
	main := ""
	for i, h := range hosts {
		v, cached, err := a.resolve.lookupInfo(ctx, h)
		what := "адрес сервера"
		if i > 0 {
			what = "адрес сервера загрузки (XHTTP)"
		}
		switch {
		case err != nil:
			a.logf("app", "%s задан именем, найти его заранее не удалось за %d мс: ядро будет искать его само", what, v.took.Milliseconds())
			continue
		case v.stale:
			a.logf("app", "%s задан именем: найти заново не удалось за %d мс, беру прежний адрес (найден %d мин назад)", what, v.took.Milliseconds(), int(time.Since(v.at).Minutes()))
		case cached:
			a.logf("app", "%s задан именем: найден заранее за %d мс (%d с назад)", what, v.took.Milliseconds(), int(time.Since(v.at).Seconds()))
		default:
			a.logf("app", "%s задан именем: найден за %d мс", what, v.took.Milliseconds())
		}
		ips[h] = v.ip
		if h == server.Address {
			main = v.ip
		}
	}
	if len(ips) == 0 {
		return "", nil
	}
	return main, ips
}

// singRun is one running sing-box adapter.
type singRun struct {
	inst     core.Instance
	bridged  model.Server
	serverIP string
}

// startSingbox starts sing-box for server and returns the Xray bridge server. bind is the
// physical interface in TUN mode ("" in proxy mode).
func (a *App) startSingbox(ctx context.Context, server model.Server, settings model.Settings, bind string, logf core.LogFunc) (*singRun, error) {
	if a.opt.SingBox == nil {
		return nil, errors.New("второе ядро sing-box не найдено рядом с программой (папка core)")
	}
	if _, err := a.opt.SingBox.Version(ctx); err != nil {
		return nil, fmt.Errorf("второе ядро sing-box не найдено рядом с программой (папка core): %w", err)
	}
	ip := ""
	if settings.Mode == "tun" || bind != "" {
		var err error
		if ip, err = a.resolve.lookup(ctx, server.Address); err != nil {
			return nil, err
		}
	}
	ports, err := prober.FreePorts(1)
	if err != nil {
		return nil, err
	}
	user, pass := prober.RandomToken(8), prober.RandomToken(16)
	cfg, err := singconf.Build(singconf.Input{Server: server, SocksPort: ports[0], User: user, Pass: pass, Settings: settings, BindInterface: bind, ServerIP: ip})
	if err != nil {
		return nil, fmt.Errorf("конфиг sing-box: %w", err)
	}
	if err := a.opt.SingBox.Test(ctx, cfg); err != nil {
		return nil, err
	}
	inst, err := a.opt.SingBox.Runner().Start(ctx, cfg, logf)
	if err != nil {
		return nil, err
	}
	if err := prober.WaitPorts(ctx, ports, inst, 10*time.Second); err != nil {
		_ = inst.Stop()
		return nil, fmt.Errorf("sing-box не запустился: %w", err)
	}
	bridged, err := singconf.Bridge(server, ports[0], user, pass)
	if err != nil {
		_ = inst.Stop()
		return nil, err
	}
	return &singRun{inst: inst, bridged: bridged, serverIP: ip}, nil
}

// probeBridge lets the prober test sing-box servers: it starts a private sing-box per
// server for the probe and returns the bridged server and a stop function.
func (a *App) probeBridge(ctx context.Context, s model.Server) (model.Server, func(), error) {
	settings := a.GetSettings()
	bind := ""
	a.mu.Lock()
	c := a.conn
	a.mu.Unlock()
	if c != nil && c.mode == "tun" {
		bind = c.bindIface
		settings.Mode = "tun"
	} else {
		settings.Mode = "proxy"
	}
	settings.Fragment = "off"
	r, err := a.startSingbox(ctx, s, settings, bind, nil)
	if err != nil {
		return model.Server{}, func() {}, err
	}
	return r.bridged, func() { _ = r.inst.Stop() }, nil
}
