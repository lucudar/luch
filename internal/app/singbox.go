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

// resolver keeps server addresses resolved before TUN takes over DNS: sing-box cannot ask
// DNS itself while Xray's WFP filter closes port 53 to every program but xray.exe.
type resolver struct {
	mu    sync.Mutex
	cache map[string]string // host -> IP
}

var fakeDNS4 = netip.MustParsePrefix("198.18.0.0/15")

func (r *resolver) get(host string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ip, ok := r.cache[host]
	return ip, ok
}

// lookup returns an IP for host: literal, cached, or resolved now (a FakeDNS answer from our
// own TUN does not count).
func (r *resolver) lookup(ctx context.Context, host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), nil
	}
	if ip, ok := r.get(host); ok {
		return ip, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", fmt.Errorf("не удалось узнать адрес сервера %s: %w", host, err)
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
		return "", errors.New("не удалось узнать настоящий адрес сервера " + host)
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]string{}
	}
	r.cache[host] = pick.String()
	r.mu.Unlock()
	return pick.String(), nil
}

// warm resolves every sing-box server's host at once (before TUN starts).
func (r *resolver) warm(ctx context.Context, servers []model.Server) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for _, s := range servers {
		if !isSingbox(s) || s.Address == "" || seen[s.Address] {
			continue
		}
		seen[s.Address] = true
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			_, _ = r.lookup(ctx, h)
		}(s.Address)
	}
	wg.Wait()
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
