package xrayconf

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/links"
	"luch/internal/model"
)

// TestLocalProviderHysteriaHopping proves actual remote-port changes, not just
// successful parsing of a hopping option or a transfer shorter than its timer.
// Two local UDP listeners share ONE upstream socket: the server sees a stable
// QUIC peer while the client changes its destination port. No public endpoint.
func TestLocalProviderHysteriaHopping(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN not set")
	}
	for _, combined := range []bool{false, true} {
		name := "fm"
		if combined {
			name = "security-fp-fm"
		}
		t.Run(name, func(t *testing.T) {
			payload := bytes.Repeat([]byte("provider-hopping-local-fixture\n"), 16384)
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for off := 0; off < len(payload); off += 8192 {
					end := min(off+8192, len(payload))
					if _, err := w.Write(payload[off:end]); err != nil {
						return
					}
					w.(http.Flusher).Flush()
					time.Sleep(2 * time.Millisecond)
				}
			}))
			defer target.Close()
			cert, key, _ := testCertificate(t, t.TempDir())
			serverPort := freePort(t)
			salamander := map[string]any{"type": "salamander", "settings": map[string]any{"password": "own-hop-mask-password"}}
			stream := map[string]any{
				"network": "hysteria", "security": "tls",
				"hysteriaSettings": map[string]any{"version": 2},
				"tlsSettings":      map[string]any{"alpn": []string{"h3"}, "certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}},
				"finalmask":        map[string]any{"udp": []any{salamander}},
			}
			serverConfig, _ := json.Marshal(map[string]any{
				"log": map[string]any{"loglevel": "warning"},
				"inbounds": []any{map[string]any{
					"listen": "127.0.0.1", "port": serverPort, "protocol": "hysteria",
					"settings":       map[string]any{"version": 2, "users": []any{map[string]any{"auth": "own-hop-password"}}},
					"streamSettings": stream,
				}},
				"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
					"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
				}}},
			})
			stopServer := startTestCore(t, bin, serverConfig, "hop-server")
			relay := newProviderHopRelay(t, serverPort)
			fm, _ := json.Marshal(map[string]any{"udp": []any{
				salamander,
				map[string]any{"type": "udphop", "settings": map[string]any{
					"mode": "intervalRemote", "interval": 5,
					"remotePorts": strconv.Itoa(relay.ports[0]) + "," + strconv.Itoa(relay.ports[1]),
				}},
			}})
			q := url.Values{"sni": {"localhost"}, "fm": {string(fm)}, "obfs": {"salamander"}, "obfs-password": {"own-hop-mask-password"}}
			if combined {
				q.Set("security", "tls")
				q.Set("fp", "chrome")
			}
			servers, err := links.Parse("hy2://own-hop-password@127.0.0.1:" + strconv.Itoa(relay.ports[0]) + "/?" + q.Encode())
			if err != nil || len(servers) != 1 || servers[0].Unsupported != "" {
				t.Fatalf("parse provider fixture: %v", err)
			}
			server := servers[0]
			var out map[string]any
			if err := json.Unmarshal(server.Outbound, &out); err != nil {
				t.Fatal(err)
			}
			object(object(out, "streamSettings"), "tlsSettings")["certificates"] = []any{map[string]any{"usage": "verify", "certificateFile": cert}}
			server.Outbound, _ = json.Marshal(out)
			httpPort := freePort(t)
			config, err := Build(Input{
				Server: server, Settings: model.Settings{Mode: "proxy"}, HTTPPort: httpPort,
				User: "local", Pass: "own-local-proxy-password",
				Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Local hopping fixture","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)},
			})
			if err != nil {
				t.Fatal(err)
			}
			startTestCore(t, bin, config, "hop-client")
			proxy, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(httpPort))
			proxy.User = url.UserPassword("local", "own-local-proxy-password")
			tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			start := time.Now()
			var verified int64
			// Each hop independently chooses a random advertised port. The
			// generous bound allows repeated selections without demanding a
			// particular random schedule; normally both are seen by hop 1/2.
			deadline := start.Add(90 * time.Second)
			for time.Now().Before(deadline) {
				response, err := client.Get(target.URL)
				if err != nil {
					if verified != 0 {
						t.Fatalf("traffic failed after %d verified bytes: %v", verified, err)
					}
					time.Sleep(50 * time.Millisecond)
					continue
				}
				body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(payload)+1)))
				response.Body.Close()
				if verified == 0 && response.StatusCode != http.StatusOK {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
					t.Fatalf("hopping changed payload: bytes=%d error=%v", len(body), err)
				}
				verified += int64(len(body))
				if time.Since(start) > 6*time.Second && relay.received[0].Load() > 0 && relay.received[1].Load() > 0 &&
					relay.replied[0].Load() > 0 && relay.replied[1].Load() > 0 {
					break
				}
			}
			rx := [2]int64{relay.received[0].Load(), relay.received[1].Load()}
			tx := [2]int64{relay.replied[0].Load(), relay.replied[1].Load()}
			if time.Since(start) <= 5*time.Second || verified == 0 || rx[0] == 0 || rx[1] == 0 || tx[0] == 0 || tx[1] == 0 {
				t.Fatalf("actual hopping unproven: received=%v replied=%v verified=%d elapsed=%s", rx, tx, verified, time.Since(start))
			}
			t.Logf("actual two-port hop: received=%v replied=%v verified=%d elapsed=%s", rx, tx, verified, time.Since(start))
			stopServer()
			client.Timeout = time.Second
			if response, err := client.Get(target.URL); err == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					t.Fatal("traffic bypassed stopped VPN")
				}
			}
		})
	}
}

type providerHopRelay struct {
	ports    [2]int
	received [2]atomic.Int64
	replied  [2]atomic.Int64
}

func newProviderHopRelay(t *testing.T, serverPort int) *providerHopRelay {
	t.Helper()
	upstream, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: serverPort})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	var listeners [2]*net.UDPConn
	relay := &providerHopRelay{}
	for i := range listeners {
		listeners[i], err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		listener := listeners[i]
		t.Cleanup(func() { listener.Close() })
		relay.ports[i] = listener.LocalAddr().(*net.UDPAddr).Port
	}
	var mu sync.Mutex
	var latestAddr *net.UDPAddr
	var latestPort int
	for i, listener := range listeners {
		go func() {
			buffer := make([]byte, 65535)
			for {
				n, addr, err := listener.ReadFromUDP(buffer)
				if err != nil {
					return
				}
				mu.Lock()
				latestAddr, latestPort = addr, i
				mu.Unlock()
				if _, err := upstream.Write(buffer[:n]); err != nil {
					return
				}
				relay.received[i].Add(1)
			}
		}()
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, err := upstream.Read(buffer)
			if err != nil {
				return
			}
			mu.Lock()
			addr, i := latestAddr, latestPort
			mu.Unlock()
			if addr != nil {
				if _, err := listeners[i].WriteToUDP(buffer[:n], addr); err != nil {
					return
				}
				relay.replied[i].Add(1)
			}
		}
	}()
	return relay
}
