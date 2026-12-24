package app

import (
	"context"
	"errors"
	"fmt"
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
	// lookupFn replaces the system resolver in tests.
	lookupFn func(ctx context.Context, host string) ([]netip.Addr, error)
}

type resolved struct {
	ip   string
	at   time.Time     // when it was found
	took time.Duration // how long the lookup took
}

// resolveTTL: a found address is used this long; also dropped on another network and after
// a failed connection.
const resolveTTL = 30 * time.Minute

var fakeDNS4 = netip.MustParsePrefix("198.18.0.0/15")

func (r *resolver) get(host string) (resolved, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.cache[host]
	if ok && time.Since(v.at) > resolveTTL {
		delete(r.cache, host)
		return resolved{}, false
	}
	return v, ok
}

// network drops every address when the network changed.
func (r *resolver) network(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.netID != id {
		r.cache = nil
		r.netID = id
	}
}

// forget drops hosts (after a failed connection: the address may have changed).
func (r *resolver) forget(hosts ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range hosts {
		delete(r.cache, h)
	}
}

// lookup returns an IP for host: literal, cached, or resolved now (a FakeDNS answer from our
// own TUN does not count).
func (r *resolver) lookup(ctx context.Context, host string) (string, error) {
	v, _, err := r.lookupInfo(ctx, host)
	return v.ip, err
}

// lookupInfo also says whether the address came from the cache.
func (r *resolver) lookupInfo(ctx context.Context, host string) (resolved, bool, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return resolved{ip: ip.Unmap().String()}, false, nil
	}
	if v, ok := r.get(host); ok {
		return v, true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	t0 := time.Now()
	look := r.lookupFn
	if look == nil {
		look = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	addrs, err := look(ctx, host)
	took := time.Since(t0)
	if err != nil {
		return resolved{took: took}, false, fmt.Errorf("не удалось узнать адрес сервера %s: %w", host, err)
	}
	var pick netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if fakeDNS4.Contains(a) || a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		if !pick.IsValid() || (a.Is4() && !pick.Is4()) {
			pick = a // prefer IPv4: IPv6 often has no route outside the tunnel
		}
	}
	if !pick.IsValid() {
		return resolved{took: took}, false, errors.New("не удалось узнать настоящий адрес сервера " + host)
	}
	v := resolved{ip: pick.String(), at: time.Now(), took: took}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]resolved{}
	}
	r.cache[host] = v
	r.mu.Unlock()
	return v, false, nil
}

// warm resolves the given hosts at once, in parallel (before TUN starts).
func (r *resolver) warm(ctx context.Context, hosts []string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			_, _, _ = r.lookupInfo(ctx, h)
		}(h)
	}
	wg.Wait()
}

// serverHosts: the names a core looks up for this server (its address and, for XHTTP with a
// separate download server, that one too), no IP literals.
var serverHosts = func(s model.Server) []string {
	if s.Address == "" {
		return nil
	}
	if _, err := netip.ParseAddr(s.Address); err == nil {
		return nil
	}
	return []string{s.Address}
}

func (a *App) dialHosts(s model.Server) []string { return serverHosts(s) }

// warmServers finds the addresses of every server before TUN starts (at most 200 names):
// a switch later, under TUN or the kill switch, has them at hand.
func (a *App) warmServers(ctx context.Context) {
	a.resolve.network(a.opt.NetworkID())
	seen := map[string]bool{}
	var hosts []string
	for _, s := range a.servers("") {
		if s.Unsupported != "" {
			continue
		}
		for _, h := range a.dialHosts(s) {
			if !seen[h] && len(hosts) < 200 {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
	}
	t0 := time.Now()
	a.resolve.warm(ctx, hosts)
	if len(hosts) > 0 {
		a.logf("app", "адреса серверов найдены заранее: имён %d, %d мс", len(hosts), time.Since(t0).Milliseconds())
	}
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
