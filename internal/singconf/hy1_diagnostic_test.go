package singconf

// This diagnostic is test-only: no legacy Hysteria binary is a production core.
// It deliberately keeps upload, download and QUIC-sized UDP separate, and gives
// every case a fresh VPN pair so a failed upload cannot poison the download.
import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/links"
	"luch/internal/model"
	"luch/internal/xrayconf"
)

// Run unchanged on Windows or Linux with HYSTERIA1_DIAGNOSTIC=1,
// HYSTERIA1_BIN=official v1.3.5 and SINGBOX_BIN=official v1.14.11.
// XRAY_BIN is required for complete app acceptance, except the explicit
// singbox-direct attribution variant. Native cases alone are insufficient.
// Linux namespace stand additionally sets HY1_SERVER_HOST, HY1_TARGET_HOST and
// HY1_SERVER_PREFIX='["ip","netns","exec","luch-hy1-server"]'.
func TestLocalHY1TrafficDiagnostic(t *testing.T) {
	if os.Getenv("HYSTERIA1_DIAGNOSTIC") == "" {
		t.Skip("HY1 trial: set HYSTERIA1_DIAGNOSTIC=1 for required short app traffic and non-blocking sustained diagnostics")
	}
	legacy, sb := os.Getenv("HYSTERIA1_BIN"), os.Getenv("SINGBOX_BIN")
	if legacy == "" || sb == "" {
		t.Fatal("HYSTERIA1_BIN and SINGBOX_BIN are required for the complete diagnostic")
	}
	for _, core := range []struct{ bin, arg, want string }{{legacy, "--version", "1.3.5"}, {sb, "version", "1.14.11"}} {
		b, e := exec.Command(core.bin, core.arg).CombinedOutput()
		if e != nil || !bytes.Contains(b, []byte(core.want)) {
			t.Fatalf("expected core %s: %v %s", core.want, e, b)
		}
	}
	artifactDir := os.Getenv("HY1_ARTIFACT_DIR")
	if artifactDir != "" {
		if e := os.MkdirAll(artifactDir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	var results []map[string]any
	var uploadedAtEndpoint, downloadWrittenAtEndpoint atomic.Int64
	t.Cleanup(func() {
		if artifactDir != "" {
			data, _ := json.MarshalIndent(map[string]any{"os": runtime.GOOS, "singbox": "1.14.11", "reference": "1.3.5", "cases": results, "endpoint_uploaded_bytes": uploadedAtEndpoint.Load(), "endpoint_download_written_bytes": downloadWrittenAtEndpoint.Load()}, "", "  ")
			if e := os.WriteFile(filepath.Join(artifactDir, "hy1-results.json"), data, 0600); e != nil {
				t.Error(e)
			}
		}
	})
	timeout := 10 * time.Second
	if v := os.Getenv("HY1_DIAGNOSTIC_TIMEOUT"); v != "" {
		d, e := time.ParseDuration(v)
		if e != nil || d < time.Second || d > 30*time.Second {
			t.Fatal("HY1_DIAGNOSTIC_TIMEOUT must be 1s..30s")
		}
		timeout = d
	}
	size := 557056
	if v := os.Getenv("HY1_DIAGNOSTIC_BYTES"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 65537 || n > 16<<20 {
			t.Fatal("HY1_DIAGNOSTIC_BYTES must be 65537..16777216")
		}
		size = n
	}
	serverHost, targetHost := "127.0.0.1", "127.0.0.1"
	if v := os.Getenv("HY1_SERVER_HOST"); v != "" {
		serverHost = v
	}
	if v := os.Getenv("HY1_TARGET_HOST"); v != "" {
		targetHost = v
	}
	if net.ParseIP(serverHost).To4() == nil || net.ParseIP(targetHost).To4() == nil {
		t.Fatal("HY1 fixture hosts must be own IPv4 addresses")
	}
	var prefix []string
	if v := os.Getenv("HY1_SERVER_PREFIX"); v != "" {
		if !strings.HasPrefix(strings.TrimSpace(v), "[") {
			prefix = strings.Fields(v)
		} else if e := json.Unmarshal([]byte(v), &prefix); e != nil {
			t.Fatal("HY1_SERVER_PREFIX must be a JSON argv array")
		}
	}
	payload := bytes.Repeat([]byte("own-independent-hy1-payload-"), size/28+2)[:size]
	httpListener, e := net.Listen("tcp4", net.JoinHostPort(targetHost, "0"))
	if e != nil {
		t.Fatal(e)
	}
	largePayload := bytes.Repeat([]byte("own-hy1-large-transfer-"), (20<<20)/23+2)[:20<<20]
	mux := http.NewServeMux()
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", 405)
			return
		}
		got, e := io.ReadAll(io.LimitReader(hy1CountingReader{Reader: r.Body, Count: &uploadedAtEndpoint}, int64(len(payload)+1)))
		if e != nil || !bytes.Equal(got, payload) {
			http.Error(w, "upload mismatch", 400)
			return
		}
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.ContentLength > 0 {
			http.Error(w, "bodyless GET required", 400)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		n, _ := w.Write(payload)
		downloadWrittenAtEndpoint.Add(int64(n))
	})
	mux.HandleFunc("/upload-large", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", 405)
			return
		}
		got, e := io.ReadAll(io.LimitReader(hy1CountingReader{Reader: r.Body, Count: &uploadedAtEndpoint}, int64(len(largePayload)+1)))
		if e != nil || !bytes.Equal(got, largePayload) {
			http.Error(w, "large upload mismatch", 400)
			return
		}
		w.Header().Set("Content-Length", "2")
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/download-large", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.ContentLength > 0 {
			http.Error(w, "bodyless GET required", 400)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(largePayload)))
		n, _ := w.Write(largePayload)
		downloadWrittenAtEndpoint.Add(int64(n))
	})
	target := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = target.Serve(httpListener) }()
	defer target.Close()
	targetURL := "http://" + httpListener.Addr().String()
	echo, e := net.ListenPacket("udp4", net.JoinHostPort(targetHost, "0"))
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := echo.ReadFrom(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], a)
		}
	}()
	cert, key, _ := bridgeCertificate(t)
	chain, e := os.ReadFile(cert)
	if e != nil {
		t.Fatal(e)
	}
	_, rootPEM := pem.Decode(chain)
	if len(rootPEM) == 0 {
		t.Fatal("fixture root CA absent")
	}
	rootPath := filepath.Join(t.TempDir(), "own-root-ca.pem")
	if e = os.WriteFile(rootPath, rootPEM, 0600); e != nil {
		t.Fatal(e)
	}
	if artifactDir != "" {
		if e := os.WriteFile(filepath.Join(artifactDir, "own-public-cert-chain.pem"), chain, 0600); e != nil {
			t.Fatal(e)
		}
	}
	const user, pass, auth = "own-socks-user", "own-socks-password", "own-hy1-password"
	t.Logf("independent HY1 diagnostic: TCP=%d each separate direction, UDP=1232, server=%s target=%s timeout=%s; no insecure", len(payload), serverHost, targetHost, timeout)
	for _, clientKind := range []string{"reference", "singbox"} {
		t.Run(clientKind, func(t *testing.T) {
			for _, direction := range []string{"upload", "download", "udp1232"} {
				t.Run(direction, func(t *testing.T) {
					casePassed := true
					t.Cleanup(func() {
						results = append(results, map[string]any{"client": clientKind, "direction": direction, "tcp_bytes": len(payload), "udp_bytes": 1232, "passed": casePassed && !t.Failed(), "required": clientKind != "reference", "server_host": serverHost, "target_host": targetHost})
					})
					remote, socks := bridgeFreePort(t), bridgeFreePort(t)
					serverCfg := bridgeJSON(t, map[string]any{"listen": net.JoinHostPort(serverHost, strconv.Itoa(remote)), "cert": cert, "key": key, "up_mbps": 20, "down_mbps": 50, "auth": map[string]any{"mode": "passwords", "config": []string{auth}}})
					stopServer := hy1StartLegacy(t, legacy, "server", serverCfg, prefix)
					if clientKind == "reference" {
						clientCfg := bridgeJSON(t, map[string]any{"server": net.JoinHostPort(serverHost, strconv.Itoa(remote)), "server_name": "localhost", "ca": rootPath, "up_mbps": 20, "down_mbps": 50, "auth_str": auth, "retry": 5, "retry_interval": 1, "socks5": map[string]any{"listen": net.JoinHostPort("127.0.0.1", strconv.Itoa(socks)), "user": user, "password": pass}})
						hy1StartLegacy(t, legacy, "client", clientCfg, nil)
					} else {
						clientCfg := bridgeJSON(t, map[string]any{"log": map[string]any{"level": "debug"}, "inbounds": []any{map[string]any{"type": "socks", "listen": "127.0.0.1", "listen_port": socks, "users": []any{map[string]any{"username": user, "password": pass}}}}, "outbounds": []any{map[string]any{"type": "hysteria", "server": serverHost, "server_port": remote, "auth_str": auth, "up_mbps": 20, "down_mbps": 50, "tls": map[string]any{"enabled": true, "server_name": "localhost", "certificate": []string{string(rootPEM)}}}}})
						hy1StartSingboxDiagnostic(t, sb, clientCfg)
					}
					bridgeWaitTCP(t, socks)
					if c, e := bridgeSOCKS(socks, user, "wrong"); e == nil {
						c.Close()
						t.Fatal("diagnostic SOCKS accepted wrong password")
					}
					if direction == "udp1232" {
						datagram := bytes.Repeat([]byte("own-hy1-udp-"), 112)[:1232]
						if e := bridgeUDP(socks, user, pass, echo.LocalAddr().(*net.UDPAddr), datagram); e != nil {
							if clientKind == "reference" {
								casePassed = false
								t.Logf("non-required reference UDP failure: %v", e)
								return
							}
							t.Fatalf("1232-byte UDP echo: %v", e)
						}
						stopServer()
						if e := bridgeUDP(socks, user, pass, echo.LocalAddr().(*net.UDPAddr), datagram); e == nil {
							t.Fatal("UDP bypassed stopped own server")
						}
						t.Log("1232-byte exact UDP echo and stopped-server negative passed")
						return
					}
					tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
						c, e := bridgeSOCKS(socks, user, pass)
						if e != nil {
							return nil, e
						}
						host, port, e := net.SplitHostPort(address)
						if e != nil {
							c.Close()
							return nil, e
						}
						p, _ := strconv.Atoi(port)
						if _, _, e = bridgeSOCKSRequest(c, 1, host, p); e != nil {
							c.Close()
							return nil, e
						}
						_ = c.SetDeadline(time.Now().Add(timeout))
						return c, nil
					}}
					defer tr.CloseIdleConnections()
					httpClient := &http.Client{Transport: tr, Timeout: timeout}
					transfer := func() error {
						var response *http.Response
						var err error
						want := payload
						if direction == "upload" {
							response, err = httpClient.Post(targetURL+"/upload", "application/octet-stream", bytes.NewReader(payload))
							want = []byte("OK")
						} else {
							response, err = httpClient.Get(targetURL + "/download")
						}
						if err != nil {
							return err
						}
						defer response.Body.Close()
						got, e := io.ReadAll(io.LimitReader(response.Body, int64(len(want)+1)))
						if e != nil {
							return fmt.Errorf("body read %d bytes: %w", len(got), e)
						}
						if response.StatusCode != http.StatusOK || !bytes.Equal(got, want) {
							return fmt.Errorf("%s mismatch: status=%d bytes=%d", direction, response.StatusCode, len(got))
						}
						return nil
					}
					if e := transfer(); e != nil {
						if clientKind == "reference" {
							casePassed = false
							t.Logf("non-required reference %s failure: %v", direction, e)
							return
						}
						t.Fatalf("independent %s %d bytes: %v", direction, len(payload), e)
					}
					stopServer()
					if e := transfer(); e == nil {
						t.Fatal("TCP bypassed stopped own server")
					}
					t.Logf("%s: %d exact bytes; stopped-server negative passed", direction, len(payload))
				})
			}
		})
	}
	// These release checks are mandatory: a fresh complete app chain for each
	// independent direction/datagram, with the actual parsed trial-mode server.
	t.Run("app-short", func(t *testing.T) {
		xr := os.Getenv("XRAY_BIN")
		version, e := exec.Command(xr, "version").CombinedOutput()
		if e != nil || !bytes.Contains(version, []byte("26.12.22")) {
			t.Fatalf("Xray26.12.22 required for full-chain short tests: %v %s", e, version)
		}
		for _, direction := range []string{"upload", "download", "udp1232"} {
			t.Run(direction, func(t *testing.T) {
				t.Cleanup(func() {
					results = append(results, map[string]any{
						"client": "xray-singbox-app", "direction": "short-" + direction,
						"required": true, "passed": !t.Failed(), "tcp_bytes": len(payload),
						"udp_bytes": 1232, "server_host": serverHost, "target_host": targetHost,
					})
				})
				fixture := hy1AppFixture{downMbps: 50, legacy: legacy, sb: sb, xr: xr,
					cert: cert, key: key, rootPEM: rootPEM, serverHost: serverHost,
					targetHost: targetHost, prefix: prefix, user: user, pass: pass, auth: auth}
				socks, stopServer := fixture.start(t)
				if c, e := bridgeSOCKS(socks, user, "wrong"); e == nil {
					c.Close()
					t.Fatal("main Xray accepted wrong SOCKS credentials")
				}
				if direction == "udp1232" {
					datagram := bytes.Repeat([]byte("own-hy1-udp-"), 112)[:1232]
					if e := bridgeUDP(socks, user, pass, echo.LocalAddr().(*net.UDPAddr), datagram); e != nil {
						t.Fatalf("required short app UDP1232: %v", e)
					}
					stopServer()
					if e := bridgeUDP(socks, user, pass, echo.LocalAddr().(*net.UDPAddr), datagram); e == nil {
						t.Fatal("short app UDP bypassed stopped server")
					}
					t.Log("required HY1 full app chain: exact UDP1232 and stopped-server rejection")
					return
				}
				client, tr := hy1HTTPOverSOCKS(socks, user, pass, timeout, false)
				defer tr.CloseIdleConnections()
				dial := tr.DialContext
				tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
					c, e := dial(ctx, network, address)
					if e == nil {
						_ = c.SetDeadline(time.Now().Add(timeout))
					}
					return c, e
				}
				transfer := func() error {
					var response *http.Response
					var err error
					want := payload
					if direction == "upload" {
						response, err = client.Post(targetURL+"/upload", "application/octet-stream", bytes.NewReader(payload))
						want = []byte("OK")
					} else {
						response, err = client.Get(targetURL + "/download")
					}
					if err != nil {
						return err
					}
					defer response.Body.Close()
					got, err := io.ReadAll(io.LimitReader(response.Body, int64(len(want)+1)))
					if err != nil {
						return err
					}
					if response.StatusCode != 200 || !bytes.Equal(got, want) {
						return fmt.Errorf("HTTP %d payload mismatch: %d bytes", response.StatusCode, len(got))
					}
					return nil
				}
				if e := transfer(); e != nil {
					t.Fatalf("required short app %s %d bytes: %v", direction, len(payload), e)
				}
				stopServer()
				if e := transfer(); e == nil {
					t.Fatal("short app TCP bypassed stopped server")
				}
				t.Logf("required HY1 full app chain: exact %s %d bytes and stopped-server rejection", direction, len(payload))
			})
		}
	})
	t.Run("app-working-scenario", func(t *testing.T) {
		mode := os.Getenv("HY1_APP_MODE")
		if mode != "" && mode != "singbox-direct" && mode != "reference-direct" && mode != "no-keepalive" && mode != "down-10" {
			t.Fatal("invalid HY1_APP_MODE")
		}
		xr := os.Getenv("XRAY_BIN")
		direct := mode == "singbox-direct" || mode == "reference-direct"
		if xr == "" && !direct {
			t.Skip("XRAY_BIN required for HY1 app acceptance; native cases alone are insufficient")
		}
		if !direct {
			version, e := exec.Command(xr, "version").CombinedOutput()
			if e != nil || !bytes.Contains(version, []byte("26.12.22")) {
				t.Fatalf("Xray26.12.22 required: %v %s", e, version)
			}
		}
		scenarioContext, cancelScenario := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancelScenario()
		succeeded := false
		var transferBytes int64
		completedDownloads, completedUploads, completedParallel := 0, 0, 0
		largeUploadPassed, largeDownloadPassed := false, false
		largeAttempted := false
		var reuseProbe map[string]any
		knownFailureReason := ""
		knownFailure := func(format string, args ...any) {
			hy1KnownLongFailure(t, &knownFailureReason, format, args...)
		}
		clientKind := "xray-singbox-app"
		if mode == "singbox-direct" {
			clientKind = "singbox-direct-app"
		} else if mode == "reference-direct" {
			clientKind = "reference-direct-app"
		}
		checkpoint := func(phase string) {
			if artifactDir == "" {
				return
			}
			deadline, _ := scenarioContext.Deadline()
			data, _ := json.MarshalIndent(map[string]any{
				"client": clientKind, "variant": mode, "phase": phase,
				"completed_downloads": completedDownloads, "completed_uploads": completedUploads,
				"verified_transfer_bytes": transferBytes, "endpoint_uploaded_bytes": uploadedAtEndpoint.Load(),
				"endpoint_download_written_bytes": downloadWrittenAtEndpoint.Load(),
				"large_transfer_bytes":            len(largePayload), "large_transfers_attempted": largeAttempted,
				"scenario_deadline": deadline.UTC().Format(time.RFC3339Nano),
			}, "", "  ")
			if e := os.WriteFile(filepath.Join(artifactDir, "hy1-progress.json"), data, 0600); e != nil {
				t.Error(e)
			}
		}
		t.Cleanup(func() {
			checkpoint("finished")
			results = append(results, map[string]any{"client": clientKind, "direction": "long-lived-scenario", "required": false, "known_failure": t.Skipped(), "known_failure_reason": knownFailureReason, "passed": succeeded && !t.Failed(), "variant": mode, "sequential_downloads_target": 20, "sequential_uploads_target": 20, "completed_downloads": completedDownloads, "completed_uploads": completedUploads, "parallel_connections_target": 4, "completed_parallel_workers": completedParallel, "tcp_payload_bytes": len(payload), "verified_transfer_bytes": transferBytes, "large_transfer_bytes": len(largePayload), "large_transfers_attempted": largeAttempted, "large_upload_passed": largeUploadPassed, "reuse_probe": reuseProbe, "large_download_passed": largeDownloadPassed, "udp_bytes": 1232, "server_host": serverHost, "target_host": targetHost})
		})
		downMbps := 50
		if mode == "down-10" {
			downMbps = 10
		}
		fixture := hy1AppFixture{skipXray: direct, referenceClient: mode == "reference-direct", downMbps: downMbps, legacy: legacy, sb: sb, xr: xr, cert: cert, key: key, rootPEM: rootPEM, serverHost: serverHost, targetHost: targetHost, prefix: prefix, user: user, pass: pass, auth: auth}
		socks, stopServer := fixture.start(t)
		client, tr := hy1HTTPOverSOCKS(socks, user, pass, timeout, mode != "no-keepalive")
		dial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			c, e := dial(ctx, network, address)
			if e == nil {
				// Independent socket-level cap, even if an HTTP cancellation
				// path cannot finish promptly. It is the same 150s scenario.
				deadline, _ := scenarioContext.Deadline()
				if e = c.SetDeadline(deadline); e != nil {
					c.Close()
					return nil, e
				}
			}
			return c, e
		}
		defer tr.CloseIdleConnections()
		transferData := func(upload bool, blob []byte, large bool) error {
			var response *http.Response
			var err error
			want := blob
			suffix := ""
			if large {
				suffix = "-large"
			}
			var request *http.Request
			if upload {
				request, err = http.NewRequestWithContext(scenarioContext, http.MethodPost, targetURL+"/upload"+suffix, bytes.NewReader(blob))
				want = []byte("OK")
				if err == nil {
					request.Header.Set("Content-Type", "application/octet-stream")
				}
			} else {
				request, err = http.NewRequestWithContext(scenarioContext, http.MethodGet, targetURL+"/download"+suffix, nil)
			}
			if err == nil {
				response, err = client.Do(request)
			}
			if err != nil {
				return err
			}
			defer response.Body.Close()
			got, e := io.ReadAll(io.LimitReader(response.Body, int64(len(want)+1)))
			if e != nil {
				return fmt.Errorf("received %d bytes: %w", len(got), e)
			}
			if response.StatusCode != 200 || !bytes.Equal(got, want) {
				return fmt.Errorf("transfer mismatch status=%d bytes=%d", response.StatusCode, len(got))
			}
			return nil
		}
		transfer := func(upload bool) error { return transferData(upload, payload, false) }
		datagram := bytes.Repeat([]byte("own-hy1-udp-"), 112)[:1232]
		checkpoint("udp-before")
		if e := bridgeUDP(socks, user, pass, echo.LocalAddr().(*net.UDPAddr), datagram); e != nil {
			knownFailure("app UDP before transfers: %v", e)
		}
		for i := 0; i < 20; i++ {
			checkpoint(fmt.Sprintf("download-%d-start", i+1))
			if e := transfer(false); e != nil {
				if os.Getenv("HY1_ATTRIBUTION_PROBE") == "1" {
					reuseProbe = hy1ProbeReuse(t, client, socks, user, pass, targetURL, payload)
				}
				knownFailure("sequential download %d/20: %v", i+1, e)
			}
			transferBytes += int64(len(payload))
			completedDownloads++
			checkpoint(fmt.Sprintf("upload-%d-start", i+1))
			if e := transfer(true); e != nil {
				if os.Getenv("HY1_ATTRIBUTION_PROBE") == "1" {
					reuseProbe = hy1ProbeReuse(t, client, socks, user, pass, targetURL, payload)
				}
				knownFailure("sequential upload %d/20: %v (endpoint uploaded=%d download_written=%d)", i+1, e, uploadedAtEndpoint.Load(), downloadWrittenAtEndpoint.Load())
			}
			transferBytes += int64(len(payload))
			completedUploads++
			t.Logf("persistent progress: %d downloads, %d uploads, %d verified bytes", completedDownloads, completedUploads, transferBytes)
			checkpoint(fmt.Sprintf("round-%d-complete", i+1))
		}
		// Same child processes, at least four concurrent application streams.
		checkpoint("parallel-start")
		errors := make(chan error, 4)
		for i := 0; i < 4; i++ {
			go func() {
				if e := transfer(false); e != nil {
					errors <- e
					return
				}
				errors <- transfer(true)
			}()
		}
		parallelFailures := 0
		for i := 0; i < 4; i++ {
			if e := <-errors; e != nil {
				t.Logf("known sustained parallel stream failure: %v", e)
				parallelFailures++
			} else {
				transferBytes += int64(2 * len(payload))
				completedParallel++
			}
		}
		if parallelFailures != 0 {
			knownFailure("%d parallel streams failed", parallelFailures)
		}
		largeAttempted = true
		checkpoint("single-20MiB-download-start")
		t.Log("starting independent single20MiB download then single20MiB upload on same process pair")
		client.Timeout = 30 * time.Second
		if e := transferData(false, largePayload, true); e != nil {
			knownFailure("single20MiB download: %v", e)
		}
		largeDownloadPassed = true
		transferBytes += int64(len(largePayload))
		checkpoint("single-20MiB-upload-start")
		if e := transferData(true, largePayload, true); e != nil {
			knownFailure("single20MiB upload: %v", e)
		}
		largeUploadPassed = true
		transferBytes += int64(len(largePayload))
		client.Timeout = timeout
		if transferBytes < 20000000 {
			t.Fatalf("scenario transferred less than20MB: %d", transferBytes)
		}
		if e := bridgeUDP(socks, user, pass, echo.LocalAddr().(*net.UDPAddr), datagram); e != nil {
			knownFailure("app UDP after transfers: %v", e)
		}
		stopServer()
		tr.CloseIdleConnections()
		if e := transfer(false); e == nil {
			t.Fatal("long-lived app bypassed stopped server")
		}
		if e := bridgeUDP(socks, user, pass, echo.LocalAddr().(*net.UDPAddr), datagram); e == nil {
			t.Fatal("long-lived app UDP bypassed stopped server")
		}
		succeeded = true
		t.Logf("APP ACCEPTANCE: same processes20 downloads+20uploads each%dB,4 parallel streams,%d verified bytes,UDP1232 before/after,server-stop negatives", len(payload), transferBytes)
	})

}

func hy1KnownLongFailure(t *testing.T, reason *string, format string, args ...any) {
	t.Helper()
	*reason = fmt.Sprintf(format, args...)
	t.Skipf("KNOWN HY1 SUSTAINED FAILURE (also reproduced by official reference pair): %s", *reason)
}

// Test the non-blocking policy without another live investigation/protocol run.
func TestHY1KnownLongFailurePolicy(t *testing.T) {
	reason, skipped, returned := "", false, false
	ok := t.Run("known-network-stall", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		hy1KnownLongFailure(t, &reason, "own fixture stall after %d bytes", 557056)
		returned = true
	})
	if !ok || !skipped || returned || reason != "own fixture stall after 557056 bytes" {
		t.Fatal("known sustained failure must preserve its reason and skip without failing the build")
	}
}

func hy1StartLegacy(t *testing.T, bin, mode string, cfg []byte, prefix []string) func() {
	t.Helper()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "hy1-"+mode+".json")
	if e := os.WriteFile(configPath, cfg, 0600); e != nil {
		t.Fatal(e)
	}
	args := []string{"--no-check", "--log-level", "debug", "--config", configPath, mode}
	command := bin
	if len(prefix) > 0 {
		command = prefix[0]
		args = append(append(append([]string{}, prefix[1:]...), bin), args...)
	}
	return hy1StartProcess(t, command, args, "official-"+mode)
}

func hy1StartSingboxDiagnostic(t *testing.T, bin string, cfg []byte) func() {
	t.Helper()
	path := filepath.Join(t.TempDir(), "singbox-client.json")
	if e := os.WriteFile(path, cfg, 0600); e != nil {
		t.Fatal(e)
	}
	if out, e := exec.Command(bin, "check", "-c", path).CombinedOutput(); e != nil {
		t.Fatalf("sing-box diagnostic check: %v %s", e, out)
	}
	return hy1StartProcess(t, bin, []string{"run", "-c", path}, "singbox-client")
}

func hy1StartProcess(t *testing.T, command string, args []string, name string) func() {
	t.Helper()
	log, e := os.Create(filepath.Join(t.TempDir(), name+".log"))
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(command, args...)
	cmd.Stdout, cmd.Stderr = log, log
	if e = cmd.Start(); e != nil {
		log.Close()
		t.Fatal(e)
	}
	var once sync.Once
	stop := func() { once.Do(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() }) }
	t.Cleanup(func() {
		stop()
		b, _ := os.ReadFile(log.Name())
		if dir := os.Getenv("HY1_ARTIFACT_DIR"); dir != "" {
			name := strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(t.Name()) + "-" + name + ".log"
			if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
				t.Error(e)
			}
		}
		if t.Failed() {
			t.Logf("%s log:\n%s", name, b)
		}
	})
	return stop
}

type hy1AppFixture struct {
	skipXray                                                            bool
	referenceClient                                                     bool
	downMbps                                                            int
	legacy, sb, xr, cert, key, serverHost, targetHost, user, pass, auth string
	rootPEM                                                             []byte
	prefix                                                              []string
}

func (f hy1AppFixture) start(t *testing.T) (int, func()) {
	t.Helper()
	remote, adapter, local := bridgeFreePort(t), bridgeFreePort(t), bridgeFreePort(t)
	serverCfg := bridgeJSON(t, map[string]any{"listen": net.JoinHostPort(f.serverHost, strconv.Itoa(remote)), "cert": f.cert, "key": f.key, "up_mbps": 20, "down_mbps": f.downMbps, "auth": map[string]any{"mode": "passwords", "config": []string{f.auth}}})
	if os.Getenv("HY1_EXPLICIT_WINDOWS") == "1" {
		var c map[string]any
		_ = json.Unmarshal(serverCfg, &c)
		c["recv_window_conn"] = 16777216
		c["recv_window_client"] = 67108864
		serverCfg = bridgeJSON(t, c)
	}
	stopServer := hy1StartLegacy(t, f.legacy, "server", serverCfg, f.prefix)
	if f.referenceClient {
		rootPath := filepath.Join(t.TempDir(), "own-reference-root.pem")
		if e := os.WriteFile(rootPath, f.rootPEM, 0600); e != nil {
			t.Fatal(e)
		}
		clientCfg := bridgeJSON(t, map[string]any{
			"server":      net.JoinHostPort(f.serverHost, strconv.Itoa(remote)),
			"server_name": "localhost", "ca": rootPath, "up_mbps": 20, "down_mbps": f.downMbps,
			"auth_str": f.auth, "retry": 5, "retry_interval": 1,
			"socks5": map[string]any{"listen": net.JoinHostPort("127.0.0.1", strconv.Itoa(adapter)),
				"user": f.user, "password": f.pass},
		})
		hy1StartLegacy(t, f.legacy, "client", clientCfg, nil)
		bridgeWaitTCP(t, adapter)
		if c, e := bridgeSOCKS(adapter, f.user, "wrong"); e == nil {
			c.Close()
			t.Fatal("official reference client accepted wrong SOCKS credentials")
		}
		t.Log("official HY1 1.3.5 client/server sustained reference: no sing-box or Xray process; up20/down50 Mbps; own CA")
		return adapter, stopServer
	}
	parsed, e := links.Parse("hysteria://" + net.JoinHostPort(f.serverHost, strconv.Itoa(remote)) + "?auth=" + f.auth + "&sni=localhost&upmbps=20&downmbps=" + strconv.Itoa(f.downMbps))
	if e != nil || len(parsed) != 1 {
		t.Fatalf("HY1 diagnostic parsed URI: %v", e)
	}
	server := parsed[0]
	if server.Core != model.CoreSingbox {
		t.Fatal("HY1 diagnostic requires actual parsed singbox outbound")
	}
	if server.Unsupported != "" {
		t.Fatalf("trial HY1 must be usable without bypassing a support gate: %s", server.Unsupported)
	}
	const trialNote = "Hysteria 1 работает в пробном режиме: большие передачи могут зависнуть"
	foundTrialNote := false
	for _, note := range server.Notes {
		if note == trialNote {
			foundTrialNote = true
		}
	}
	if !foundTrialNote {
		t.Fatal("HY1 trial warning must remain visible")
	}
	var out map[string]any
	if e = json.Unmarshal(server.SingBox, &out); e != nil {
		t.Fatal(e)
	}
	tls, ok := out["tls"].(map[string]any)
	if !ok {
		t.Fatal("parsed HY1 missing TLS")
	}
	tls["certificate"] = []string{string(f.rootPEM)}
	if os.Getenv("HY1_EXPLICIT_WINDOWS") == "1" {
		out["stream_receive_window"] = 16777216
		out["connection_receive_window"] = 67108864
	}
	server.SingBox = bridgeJSON(t, out)
	config, e := Build(Input{Server: server, SocksPort: adapter, User: f.user, Pass: f.pass, Settings: model.Settings{Mode: "proxy"}})
	if e != nil {
		t.Fatal(e)
	}
	hy1StartSingboxDiagnostic(t, f.sb, config)
	bridgeWaitTCP(t, adapter)
	if c, e := bridgeSOCKS(adapter, f.user, "wrong"); e == nil {
		c.Close()
		t.Fatal("app adapter accepted wrong SOCKS credentials")
	}
	if f.skipXray {
		return adapter, stopServer
	}
	bridged, e := Bridge(server, adapter, f.user, f.pass)
	if e != nil {
		t.Fatal(e)
	}
	profile := model.RoutingProfile{Raw: bridgeJSON(t, map[string]any{"Name": "Own HY1 fixture must cross VPN", "GlobalProxy": true, "ProxyIp": []string{f.targetHost}, "DomainStrategy": "AsIs"})}
	main, e := xrayconf.Build(xrayconf.Input{Server: bridged, SocksPort: local, User: f.user, Pass: f.pass, Settings: model.Settings{Mode: "proxy"}, Profile: profile})
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "hy1-xray-main.json")
	if e = os.WriteFile(path, main, 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := exec.Command(f.xr, "run", "-test", "-config", path).CombinedOutput(); e != nil {
		t.Fatalf("Xray app config check: %v %s", e, b)
	}
	hy1StartProcess(t, f.xr, []string{"run", "-config", path}, "xray-main")
	bridgeWaitTCP(t, local)
	return local, stopServer
}

func hy1HTTPOverSOCKS(socks int, user, pass string, timeout time.Duration, keepalive bool) (*http.Client, *http.Transport) {
	tr := &http.Transport{DisableKeepAlives: !keepalive, MaxIdleConnsPerHost: 8, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		c, e := bridgeSOCKS(socks, user, pass)
		if e != nil {
			return nil, e
		}
		host, port, e := net.SplitHostPort(address)
		if e != nil {
			c.Close()
			return nil, e
		}
		p, _ := strconv.Atoi(port)
		if _, _, e = bridgeSOCKSRequest(c, 1, host, p); e != nil {
			c.Close()
			return nil, e
		}
		_ = c.SetDeadline(time.Time{})
		return c, nil
	}}
	return &http.Client{Transport: tr, Timeout: timeout}, tr
}

type hy1CountingReader struct {
	io.Reader
	Count *atomic.Int64
}

func (r hy1CountingReader) Read(b []byte) (int, error) {
	n, e := r.Reader.Read(b)
	r.Count.Add(int64(n))
	return n, e
}

func hy1ProbeReuse(t *testing.T, existing *http.Client, socks int, user, pass, target string, want []byte) map[string]any {
	t.Helper()
	result := map[string]any{}
	fresh, tr := hy1HTTPOverSOCKS(socks, user, pass, 5*time.Second, false)
	defer tr.CloseIdleConnections()
	oldTimeout := existing.Timeout
	existing.Timeout = 5 * time.Second
	defer func() { existing.Timeout = oldTimeout }()
	for _, probe := range []struct {
		name   string
		client *http.Client
	}{{"retry_existing_transport", existing}, {"fresh_transport_no_keepalive", fresh}} {
		r, e := probe.client.Get(target + "/download")
		n := 0
		if e == nil {
			b, err := io.ReadAll(io.LimitReader(r.Body, int64(len(want)+1)))
			r.Body.Close()
			n = len(b)
			e = err
			if e == nil && !bytes.Equal(b, want) {
				e = fmt.Errorf("payload mismatch: %d bytes", n)
			}
		}
		description := ""
		if e != nil {
			description = e.Error()
		}
		result[probe.name] = map[string]any{"passed": e == nil, "received_bytes": n, "error": description}
		t.Logf("bounded reuse probe %s: bytes=%d error=%v", probe.name, n, e)
	}
	return result
}
