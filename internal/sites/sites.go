// Package sites checks a bounded sample of HTTPS traffic through an injected dialer.
package sites

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/proxy"
	"luch/internal/model"
)

type Site struct{ Name, Host, URL string }

// Options uses safe defaults for zero values. RootCAs nil uses the system trust store.
type Options struct {
	Parallel                             int
	Timeout, StallTimeout, SlowThreshold time.Duration
	RootCAs                              *x509.CertPool
}

func Default() []Site {
	return []Site{
		{"YouTube", "www.youtube.com", "https://www.youtube.com/"},
		{"Discord", "discord.com", "https://discord.com/"},
		{"Instagram", "www.instagram.com", "https://www.instagram.com/"},
		{"X", "x.com", "https://x.com/"},
		{"Telegram Web", "web.telegram.org", "https://web.telegram.org/"},
		{"ChatGPT", "chatgpt.com", "https://chatgpt.com/"},
		{"Google", "www.google.com", "https://www.google.com/"},
		{"Википедия", "ru.wikipedia.org", "https://ru.wikipedia.org/"},
		{"Обычный сайт", "example.com", "https://example.com/"}, // control: fails only when nothing gets through
	}
}

// SOCKSDialer resolves destination names at the SOCKS proxy, not through local DNS.
func SOCKSDialer(addr, user, pass string) func(context.Context, string, string) (net.Conn, error) {
	var auth *proxy.Auth
	if user != "" || pass != "" {
		auth = &proxy.Auth{User: user, Password: pass}
	}
	d, err := proxy.SOCKS5("tcp", addr, auth, &net.Dialer{})
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		if err != nil {
			return nil, err
		}
		return d.(proxy.ContextDialer).DialContext(ctx, network, target)
	}
}

// Check preserves input ordering; at most four checks run concurrently by default.
// It follows no redirects and sends no credentials, cookies or telemetry.
func Check(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), sites []Site, opt Options) []model.SiteCheck {
	if opt.Parallel <= 0 {
		opt.Parallel = 4
	}
	if opt.Parallel > 16 {
		opt.Parallel = 16
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	if opt.StallTimeout <= 0 {
		opt.StallTimeout = 2 * time.Second
	}
	if opt.SlowThreshold <= 0 {
		opt.SlowThreshold = 1500 * time.Millisecond
	}
	out := make([]model.SiteCheck, len(sites))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < opt.Parallel; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				out[i] = check(ctx, dial, sites[i], opt)
			}
		}()
	}
	for i := range sites {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out
}

type timedReader struct {
	net.Conn
	start    time.Time
	first    time.Duration
	seen     bool
	stall    time.Duration
	deadline time.Time
}

func (r *timedReader) Read(p []byte) (int, error) {
	end := time.Now().Add(r.stall)
	if end.After(r.deadline) {
		end = r.deadline
	}
	_ = r.Conn.SetReadDeadline(end)
	n, e := r.Conn.Read(p)
	if n > 0 && !r.seen {
		r.first = time.Since(r.start)
		r.seen = true
	}
	return n, e
}
func check(parent context.Context, dial func(context.Context, string, string) (net.Conn, error), s Site, o Options) (out model.SiteCheck) {
	out = model.SiteCheck{Name: s.Name, Host: s.Host, State: "down", Reason: "Не удалось подключиться"}
	u, e := url.Parse(s.URL)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		out.Reason = "Неверный адрес сайта"
		return
	}
	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()
	start := time.Now()
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}
	conn, e := dial(ctx, "tcp", addr)
	if e != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), RootCAs: o.RootCAs, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if e = tc.HandshakeContext(ctx); e != nil {
		if ne, ok := e.(net.Error); ok && ne.Timeout() {
			out.Reason = "Истекло время подключения"
		} else {
			out.State = "blocked"
			out.Reason = "TLS-соединение прервано"
		}
		return
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	req.Close = true
	if e = req.Write(tc); e != nil {
		out.State = "blocked"
		out.Reason = "Соединение прервано"
		return
	}
	r := &timedReader{Conn: tc, start: start, stall: o.StallTimeout, deadline: deadline}
	defer func() {
		if r.seen {
			out.Ms = int(r.first.Milliseconds())
		}
	}()
	resp, e := http.ReadResponse(bufio.NewReaderSize(io.LimitReader(r, 96<<10), 4096), req)
	if e != nil {
		if r.seen {
			out.State = "blocked"
			out.Reason = "Ответ сайта прерван"
		} else {
			out.Reason = "Нет ответа сайта"
		}
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == 403 || resp.StatusCode == 451 {
		out.State = "blocked"
		out.Reason = "Сайт ограничил доступ"
		return
	}
	_, e = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if e != nil {
		out.State = "blocked"
		out.Reason = "Передача данных остановилась"
		return
	}
	if resp.StatusCode >= 500 {
		out.State = "down"
		out.Reason = "Ошибка сайта"
		return
	}
	out.State = "ok"
	out.Reason = "Сайт доступен"
	if r.first > o.SlowThreshold || time.Since(start) > o.SlowThreshold {
		out.State = "slow"
		out.Reason = "Сайт отвечает медленно"
	}
	return
}
