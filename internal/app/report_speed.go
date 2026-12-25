package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
	"luch/internal/model"
)

const reportMaxBytes = 25_000_000

type reportTarget struct{ Name, Download, Latency, TCP string }

func defaultReportTargets() []reportTarget {
	// Cloudflare's purpose-built, size-bounded endpoint avoids third-party speed tools.
	// Yandex's small public portal is only a regional reachability/TTFB control: no
	// undocumented RU large-file URL, and no regional throughput comparison is claimed.
	return []reportTarget{
		{"Cloudflare", "https://speed.cloudflare.com/__down?bytes=25000000", "https://speed.cloudflare.com/__down?bytes=0", "1.1.1.1:443"},
		{"Yandex (RU, только задержка)", "", "https://ya.ru/", "ya.ru:443"},
	}
}

func reportClient(dial reportDial) *http.Client {
	return &http.Client{
		Transport: &http.Transport{DialContext: dial, Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
			TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second, MaxResponseHeaderBytes: 64 << 10},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func reportSOCKSDial(c reportConnection) (reportDial, error) {
	var auth *proxy.Auth
	if c.user != "" || c.pass != "" {
		auth = &proxy.Auth{User: c.user, Password: c.pass}
	}
	d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", c.port), auth, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("SOCKS не поддерживает отмену")
	}
	return cd.DialContext, nil
}

func reportSpeeds(ctx context.Context, c reportConnection, st model.Status, targets []reportTarget) string {
	results := make([]string, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if c.mode == "tun" && c.iface == "" {
			results[0] = "\nНапрямую: не измерено — физический интерфейс неизвестен (не подменяем прямой замер TUN-маршрутом).\n"
			return
		}
		if st.NetBlocked {
			results[0] = "\nНапрямую: не измерено — kill switch держит сеть закрытой; фильтры не менялись.\n"
			return
		}
		d, err := reportDirectDial(c.iface)
		if err != nil {
			results[0] = fmt.Sprintf("\nНапрямую: %v\n", err)
			return
		}
		results[0] = measureReportPath(ctx, "Напрямую (без системного прокси, с привязкой в TUN)", d, targets)
	}()
	go func() {
		defer wg.Done()
		if st.State != model.StateOn || c.port == 0 {
			results[1] = "\nЧерез текущий сервер: VPN не подключён; измерен только доступный прямой путь.\n"
			return
		}
		d, err := reportSOCKSDial(c)
		if err != nil {
			results[1] = fmt.Sprintf("\nЧерез текущий сервер: %v\n", err)
			return
		}
		results[1] = measureReportPath(ctx, "Через текущий сервер (локальный SOCKS, адрес и пароль скрыты)", d, targets)
	}()
	wg.Wait()
	return "\nСкорость и задержка (до 25 MB / 10 s на путь; два пути одновременно):\n" +
		"Cloudflare — ограниченный публичный тестовый download. Yandex — региональный контроль TCP/TTFB, не тест скорости.\n" +
		"TCP и HTTP TTFB: медиана 5 попыток, новое соединение; TTFB включает DNS/TCP/TLS. Скорость — полезная нагрузка, не тариф; параллельные пути делят канал.\n" +
		"Прямой тест в TUN использует DNS 1.1.1.1:53 с той же физической привязкой; системные DNS и kill switch не меняются.\n" +
		"Kill switch может запретить прямой тест даже при рабочем VPN. SOCKS следует текущим правилам маршрутизации (включая direct-правила), а не принудительному маршруту.\n" +
		results[0] + results[1]
}

func measureReportPath(ctx context.Context, name string, dial reportDial, targets []reportTarget) string {
	client := reportClient(dial)
	defer client.CloseIdleConnections()
	var b strings.Builder
	fmt.Fprintf(&b, "\n%s:\n", name)
	// Latency and the single bounded download share the path's parent deadline.
	out := make([]string, len(targets)+1)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t reportTarget) {
			defer wg.Done()
			tcp, ttfb := []float64{}, []float64{}
			var lastTCP, lastHTTP error
			for n := 0; n < 5; n++ {
				if ctx.Err() != nil {
					break
				}
				start := time.Now()
				sampleCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				conn, err := dial(sampleCtx, "tcp", t.TCP)
				cancel()
				if err == nil {
					tcp = append(tcp, float64(time.Since(start).Microseconds())/1000)
					_ = conn.Close()
				} else {
					lastTCP = err
				}
				sampleCtx, cancel = context.WithTimeout(ctx, 3*time.Second)
				start = time.Now()
				var first time.Duration
				req, err := http.NewRequestWithContext(sampleCtx, http.MethodGet, t.Latency, nil)
				if err == nil {
					req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotFirstResponseByte: func() { first = time.Since(start) }}))
					resp, e := client.Do(req)
					err = e
					if resp != nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
						_ = resp.Body.Close()
						if resp.StatusCode < 200 || resp.StatusCode >= 300 {
							err = fmt.Errorf("HTTP %d", resp.StatusCode)
						}
					}
				}
				cancel()
				if err == nil && first > 0 {
					ttfb = append(ttfb, float64(first.Microseconds())/1000)
				} else {
					lastHTTP = err
				}
			}
			out[i] = fmt.Sprintf("  %s TCP %s: %s; HTTP TTFB: %s\n", t.Name, t.TCP, reportMedian(tcp, lastTCP), reportMedian(ttfb, lastHTTP))
		}(i, t)
	}
	for _, t := range targets {
		if t.Download == "" {
			continue
		}
		wg.Add(1)
		go func(t reportTarget) {
			defer wg.Done()
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			start := time.Now()
			req, err := http.NewRequestWithContext(dctx, http.MethodGet, t.Download, nil)
			var n int64
			if err == nil {
				resp, e := client.Do(req)
				err = e
				if resp != nil {
					if resp.StatusCode != http.StatusOK {
						err = fmt.Errorf("HTTP %d", resp.StatusCode)
					} else {
						n, err = io.Copy(io.Discard, io.LimitReader(resp.Body, reportMaxBytes))
					}
					_ = resp.Body.Close()
				}
			}
			elapsed := time.Since(start)
			rate := float64(n) * 8 / elapsed.Seconds() / 1e6
			state := "ok"
			if err != nil {
				state = err.Error()
			}
			out[len(targets)] = fmt.Sprintf("  Download %s: %.2f Mbit/s, %d bytes, %d ms, %s\n", t.Name, rate, n, elapsed.Milliseconds(), state)
		}(t)
		break
	}
	wg.Wait()
	for _, s := range out {
		b.WriteString(s)
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(&b, "  Лимит замера: %v\n", err)
	}
	return b.String()
}

func reportMedian(samples []float64, err error) string {
	if len(samples) == 0 {
		return fmt.Sprintf("нет ответа (0/5): %v", err)
	}
	sort.Float64s(samples)
	v := samples[len(samples)/2]
	if len(samples)%2 == 0 {
		v = (samples[len(samples)/2-1] + v) / 2
	}
	return fmt.Sprintf("%.2f ms (%d/5)", v, len(samples))
}
