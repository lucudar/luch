package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// tunCheckTargets: a name that needs DNS and an address that does not, on two networks.
var tunCheckTargets = []struct{ host, url string }{
	{"www.gstatic.com", "https://www.gstatic.com/generate_204"},
	{"cp.cloudflare.com", "https://cp.cloudflare.com/generate_204"},
}

// tunCheck: this process is not the core, so its connections follow the system routes into
// the TUN and its lookups go to the TUN's DNS. Retries until timeout: Windows may take a
// few seconds to configure a new adapter.
func tunCheck(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second, DisableKeepAlives: true}, Timeout: 6 * time.Second}
	var dnsErr, httpErr error
	for {
		for _, t := range tunCheckTargets {
			lctx, lc := context.WithTimeout(ctx, 4*time.Second)
			_, err := net.DefaultResolver.LookupHost(lctx, t.host)
			lc()
			if err != nil {
				dnsErr = err
				continue
			}
			dnsErr = nil
			req, _ := http.NewRequestWithContext(ctx, "GET", t.url, nil)
			resp, err := client.Do(req)
			if err != nil {
				httpErr = err
				continue
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
			httpErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		select {
		case <-ctx.Done():
			switch {
			case dnsErr != nil:
				return fmt.Errorf("DNS через TUN не отвечает (%v)", shortNetErr(dnsErr))
			case httpErr != nil:
				return fmt.Errorf("соединения через TUN не устанавливаются (%v)", shortNetErr(httpErr))
			}
			return errors.New("нет ответа")
		case <-time.After(time.Second):
		}
	}
}

func shortNetErr(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "таймаут DNS"
		}
		return "ошибка DNS: " + dnsErr.Err
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "таймаут"
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
