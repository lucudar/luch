package links_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/model"
	"luch/internal/singconf"
	"luch/internal/xrayconf"
)

// Functional interoperability only: own certificates, listeners and passwords.
// The leaf has no IP SAN: losing servername=localhost must break verification.
func TestLocalHysteriaTailAliases(t *testing.T) {
	xr, sb := os.Getenv("XRAY_BIN"), os.Getenv("SINGBOX_BIN")
	if xr == "" || sb == "" {
		t.Skip("XRAY_BIN and SINGBOX_BIN required for real local traffic")
	}
	cert, key := tailCertificate(t)
	payload := bytes.Repeat([]byte{0, 1, 2, 3, 251, 252, 253, 254}, 69632)
	var requests atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		for off := 0; off < len(payload); off += 8192 {
			if _, err := w.Write(payload[off:min(off+8192, len(payload))]); err != nil {
				return
			}
			if r.URL.Path == "/slow" {
				w.(http.Flusher).Flush()
				time.Sleep(20 * time.Millisecond)
			}
		}
	}))
	defer target.Close()
	for _, scheme := range []string{"hy2", "hysteria"} {
		scenarios := []string{"servername", "servername-foreign", "mportHopInt"}
		if scheme == "hysteria" {
			scenarios = []string{"canonical-sni-control", "servername", "servername-foreign", "canonical-mport-control", "mportHopInt"}
		}
		for _, scenario := range scenarios {
			t.Run(scheme+"/"+scenario, func(t *testing.T) {
				isXray := scheme == "hy2"
				bin := sb
				core := "singbox"
				if isXray {
					bin = xr
					core = "xray"
				} else if os.Getenv("HYSTERIA1_BIN") == "" {
					t.Skip("HYSTERIA1_BIN required for the official v1.3.5 HY1 test server")
				}
				vpnPort := tailPort(t, "udp")
				server := map[string]any{
					"listen": net.JoinHostPort("127.0.0.1", strconv.Itoa(vpnPort)),
					"cert":   cert, "key": key, "up_mbps": 20, "down_mbps": 50,
					"auth": map[string]any{"mode": "passwords", "config": []string{"own-tail-vpn-password"}},
				}
				if isXray {
					server = map[string]any{
						"log": map[string]any{"loglevel": "warning"},
						"inbounds": []any{map[string]any{
							"listen": "127.0.0.1", "port": vpnPort, "protocol": "hysteria",
							"settings": map[string]any{"version": 2, "users": []any{map[string]any{"auth": "own-tail-vpn-password"}}},
							"streamSettings": map[string]any{
								"network": "hysteria", "security": "tls", "hysteriaSettings": map[string]any{"version": 2},
								"tlsSettings": map[string]any{"alpn": []string{"h3"}, "certificates": []any{map[string]any{"certificateFile": cert, "keyFile": key}}},
							},
						}},
						"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
							"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}},
						}}},
					}
				}
				serverBin, serverCore := bin, core
				if !isXray {
					serverBin, serverCore = os.Getenv("HYSTERIA1_BIN"), "hy1"
				}
				stopVPN := tailStartCore(t, serverBin, serverCore, server, "server")
				q := url.Values{"servername": {"localhost"}}
				if scenario == "canonical-sni-control" {
					q.Del("servername")
					q.Set("sni", "localhost")
				}
				if scenario == "servername-foreign" {
					q.Set("servername", "foreign.test")
				}
				var relay *tailHopRelay
				if scenario == "mportHopInt" || scenario == "canonical-mport-control" {
					relay = tailNewHopRelay(t, vpnPort)
					q.Set("mport", strconv.Itoa(relay.ports[0])+","+strconv.Itoa(relay.ports[1]))
					if scenario == "canonical-mport-control" {
						q.Del("servername")
						q.Set("sni", "localhost")
						q.Set("hopInterval", "5")
					} else {
						q.Set("mportHopInt", "5")
					}
					vpnPort = relay.ports[0]
				}
				s := one(t, scheme+"://own-tail-vpn-password@127.0.0.1:"+strconv.Itoa(vpnPort)+"?"+q.Encode())
				if s.Unsupported != "" || s.Security != "tls" {
					t.Fatalf("required alias rejected or weakened: %s", s.Unsupported)
				}
				httpPort := tailPort(t, "tcp")
				adapterPort := httpPort
				if !isXray {
					adapterPort = tailPort(t, "tcp")
				}
				raw := s.SingBox
				if isXray {
					raw = s.Outbound
				}
				out := object(t, raw)
				clientConfig := map[string]any{
					"log": map[string]any{"level": "warn"},
					"inbounds": []any{map[string]any{
						"type": "socks", "listen": "127.0.0.1", "listen_port": adapterPort,
						"users": []any{map[string]any{"username": "local", "password": "own-tail-proxy-password"}},
					}},
					"outbounds": []any{out},
				}
				if isXray {
					out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["certificates"] = []any{map[string]any{"usage": "verify", "certificateFile": cert}}
					clientConfig = map[string]any{
						"log": map[string]any{"loglevel": "warning"},
						"inbounds": []any{map[string]any{
							"listen": "127.0.0.1", "port": httpPort, "protocol": "http",
							"settings": map[string]any{"accounts": []any{map[string]any{"user": "local", "pass": "own-tail-proxy-password"}}},
						}},
						"outbounds": []any{out},
					}
				} else {
					ca, err := os.ReadFile(cert)
					if err != nil {
						t.Fatal(err)
					}
					out["tls"].(map[string]any)["certificate"] = []string{string(ca)}
					s.SingBox, _ = json.Marshal(out)
					generated, err := singconf.Build(singconf.Input{
						Server: s, SocksPort: adapterPort, User: "local", Pass: "own-tail-proxy-password",
						Settings: model.Settings{Mode: "proxy"},
					})
					if err != nil {
						t.Fatal(err)
					}
					clientConfig = object(t, generated)
				}
				tailStartCore(t, bin, core, clientConfig, "client")
				if !isXray {
					// Match the actual application path, not sing-box's
					// unrelated HTTP inbound: Xray HTTP -> authenticated
					// SOCKS -> sing-box -> official HY1 server.
					tailWaitListener(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(adapterPort)))
					bridged, err := singconf.Bridge(s, adapterPort, "local", "own-tail-proxy-password")
					if err != nil {
						t.Fatal(err)
					}
					generated, err := xrayconf.Build(xrayconf.Input{
						Server: bridged, Settings: model.Settings{Mode: "proxy"}, HTTPPort: httpPort,
						User: "local", Pass: "own-tail-proxy-password",
						Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Own alias fixture","GlobalProxy":"true","ProxyIp":["127.0.0.1"],"DomainStrategy":"AsIs"}`)},
					})
					if err != nil {
						t.Fatal(err)
					}
					tailStartCore(t, xr, "xray", object(t, generated), "front")
				}
				address := "127.0.0.1:" + strconv.Itoa(httpPort)
				tailWaitListener(t, address)
				proxy, _ := url.Parse("http://" + address)
				proxy.User = url.UserPassword("local", "own-tail-proxy-password")
				tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
				defer tr.CloseIdleConnections()
				client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
				if !isXray {
					client.Timeout = 20 * time.Second
				}
				lastBytes, lastStatus := 0, 0
				var lastTotal, lastBody time.Duration
				get := func(path string) bool {
					lastBytes, lastStatus = 0, 0
					started := time.Now()
					response, err := client.Get(target.URL + path)
					if err != nil {
						lastTotal = time.Since(started)
						return false
					}
					defer response.Body.Close()
					bodyStarted := time.Now()
					body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(payload)+1)))
					lastBody, lastTotal = time.Since(bodyStarted), time.Since(started)
					lastBytes, lastStatus = len(body), response.StatusCode
					return err == nil && response.StatusCode == 200 && bytes.Equal(body, payload)
				}
				before := requests.Load()
				if scenario == "servername-foreign" {
					for i := 0; i < 3; i++ {
						if get("") {
							t.Fatal("foreign SNI was accepted")
						}
					}
					if requests.Load() != before {
						t.Fatal("foreign SNI reached protected target")
					}
					t.Log("foreign lowercase servername rejected, zero target requests")
					return
				}
				deadline := time.Now().Add(10 * time.Second)
				if relay != nil {
					deadline = time.Now().Add(90 * time.Second)
				}
				firstTransferDeadline := time.Now().Add(10 * time.Second)
				verified := 0
				for {
					path := ""
					if relay != nil {
						path = "/slow"
					}
					if get(path) {
						verified += len(payload)
						if relay == nil || !isXray || relay.requests[0].Load() > 0 && relay.requests[1].Load() > 0 && relay.responses[0].Load() > 0 && relay.responses[1].Load() > 0 {
							break
						}
					} else if verified != 0 {
						t.Fatal("traffic failed after a verified transfer")
					} else if !isXray {
						t.Fatalf("single 557056-byte control incomplete: received=%d status=%d target_requests=%d", lastBytes, lastStatus, requests.Load()-before)
					}
					if verified == 0 && time.Now().After(firstTransferDeadline) {
						t.Fatalf("first 557056-byte transfer incomplete: received=%d status=%d target_requests=%d", lastBytes, lastStatus, requests.Load()-before)
					}
					if time.Now().After(deadline) {
						t.Fatal("required alias did not carry verified traffic across both hopping ports")
					}
					time.Sleep(30 * time.Millisecond)
				}
				t.Logf("verified %d bytes with strict fixture-CA trust; last 557056-byte HTTP request %.3fs, body %.3fs (excludes core start/stop)", verified, lastTotal.Seconds(), lastBody.Seconds())
				if relay != nil {
					t.Log("hopping fixture deliberately delays each 8192-byte target chunk by 20ms; it is not a speed benchmark")
					t.Logf("hopping destination-port request/response counts: %d/%d, %d/%d", relay.requests[0].Load(), relay.responses[0].Load(), relay.requests[1].Load(), relay.responses[1].Load())
				}
				stopVPN()
				client.Timeout = time.Second
				if get("") {
					t.Fatal("traffic bypassed stopped VPN server")
				}
			})
		}
	}
}

func tailWaitListener(t *testing.T, address string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("local authenticated listener not ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func tailPort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	c, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.Addr().(*net.TCPAddr).Port
}

func tailCertificate(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func tailStartCore(t *testing.T, bin, core string, config map[string]any, name string) func() {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name+".json")
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	check, run := []string{"check", "-c", path}, []string{"run", "-c", path}
	if core == "xray" {
		check, run = []string{"run", "-test", "-config", path}, []string{"run", "-config", path}
	} else if core == "hy1" {
		check, run = nil, []string{"--no-check", "--log-level", "warn", "--config", path, "server"}
	}
	if check != nil {
		if output, err := exec.Command(bin, check...).CombinedOutput(); err != nil {
			t.Fatalf("core rejected %s fixture: %v\n%s", name, err, output)
		}
	}
	log, err := os.Create(filepath.Join(dir, name+".log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, run...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = log.Close()
			if t.Failed() {
				data, _ := os.ReadFile(log.Name())
				if len(data) > 12000 {
					data = data[len(data)-12000:]
				}
				t.Logf("own %s core output (last 12KB):\n%s", name, data)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// Two destination ports share one upstream UDP socket, so the server's QUIC
// peer remains stable while the client's actual destination port changes.
type tailHopRelay struct {
	ports               [2]int
	requests, responses [2]atomic.Int64
	listeners           [2]net.PacketConn
	up                  *net.UDPConn
	mu                  sync.Mutex
	latest              net.Addr
	index               int
}

func tailNewHopRelay(t *testing.T, port int) *tailHopRelay {
	t.Helper()
	r := &tailHopRelay{}
	var err error
	r.up, err = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		r.up.Close()
		for _, c := range r.listeners {
			if c != nil {
				c.Close()
			}
		}
	})
	for i := range r.listeners {
		r.listeners[i], err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		r.ports[i] = r.listeners[i].LocalAddr().(*net.UDPAddr).Port
		go func(i int) {
			buf := make([]byte, 65535)
			for {
				n, from, err := r.listeners[i].ReadFrom(buf)
				if err != nil {
					return
				}
				r.mu.Lock()
				r.latest, r.index = from, i
				r.mu.Unlock()
				r.requests[i].Add(1)
				_, _ = r.up.Write(buf[:n])
			}
		}(i)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := r.up.Read(buf)
			if err != nil {
				return
			}
			r.mu.Lock()
			addr, i := r.latest, r.index
			r.mu.Unlock()
			if addr != nil {
				r.responses[i].Add(1)
				_, _ = r.listeners[i].WriteTo(buf[:n], addr)
			}
		}
	}()
	return r
}
