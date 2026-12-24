package singconf

// Permanent opt-in integration controls. No downloads or third-party VPNs.
// Run using run-bridge-controls-veth.sh: Go test and HTTP/UDP targets live in
// the client namespace, while only the own TLS VPN server lives in the server
// namespace. No TUN/WFP claims. Uses the existing test-only SOCKS/CA helpers.
import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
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

const pcSmall = 557056
const pcLarge = 20 * 1024 * 1024
const pcUser = "own-control-user"
const pcPass = "own-control-password"

func TestPersistentBridgeControls(t *testing.T) {
	if os.Getenv("PERSISTENT_CONTROLS") != "1" {
		t.Skip("opt-in: use run-bridge-controls-veth.sh with installed official cores")
	}
	sb, xr := os.Getenv("SINGBOX_BIN"), os.Getenv("XRAY_BIN")
	for _, c := range []struct{ bin, want string }{{sb, "1.14.11"}, {xr, "26.12.22"}} {
		b, e := exec.Command(c.bin, "version").CombinedOutput()
		if e != nil || !bytes.Contains(b, []byte(c.want)) {
			t.Fatalf("required core %s unavailable: %v %s", c.want, e, b)
		}
	}
	if os.Getenv("PC_TARGET_IP") != "10.203.0.2" || os.Getenv("PC_SERVER_IP") != "10.203.0.1" {
		t.Fatal("required own veth client/server IP environment missing; use runner")
	}
	var prefix []string
	if e := json.Unmarshal([]byte(os.Getenv("PC_SERVER_PREFIX")), &prefix); e != nil || len(prefix) == 0 {
		t.Fatal("PC_SERVER_PREFIX must be JSON argv for ip netns exec server namespace")
	}
	for _, protocol := range []string{"tuic", "anytls", "vless"} {
		t.Run(protocol, func(t *testing.T) { pcScenario(t, protocol, sb, xr, prefix) })
	}
}

func pcPayload(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte((i*131 + i/257 + 17) % 251)
	}
	return p
}

func pcScenario(t *testing.T, protocol, sb, xr string, prefix []string) {
	dir := filepath.Join(os.Getenv("PC_EVIDENCE"), protocol)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	success := false
	start := time.Now()
	var downloads, uploads atomic.Int64
	seqDown, seqUp, largeDown, largeUp, parallelDone, udpDone := 0, 0, 0, 0, 0, 0
	authRejected, stoppedTCP, stoppedUDP := false, false, false
	processIDs := map[string]int{}
	stableLifetimes := false
	defer func() {
		summary := map[string]any{"protocol": protocol, "passed": success && !t.Failed(),
			"verified_downloads": downloads.Load(), "verified_uploads": uploads.Load(),
			"required_sequential_each_direction": 10, "sequential_bytes": pcSmall, "single_large_bytes_each_direction": pcLarge,
			"required_parallel_connections": 4, "udp_bytes_before_after": 1232,
			"actual_sequential_downloads": seqDown, "actual_sequential_uploads": seqUp,
			"actual_single_large_downloads": largeDown, "actual_single_large_uploads": largeUp,
			"actual_parallel_connections_verified_both_directions": parallelDone,
			"actual_udp_echoes_verified":                           udpDone, "missing_wrong_auth_rejected": authRejected,
			"stopped_server_tcp_rejected": stoppedTCP, "stopped_server_udp_rejected": stoppedUDP,
			"one_start_each_stable_process_lifetimes": stableLifetimes, "process_ids": processIDs,
			"duration_ms": time.Since(start).Milliseconds(),
			"chain":       "parsed URI -> singconf.Build -> authenticated SOCKS -> Bridge -> xrayconf.Build; requests enter Xray"}
		b, _ := json.MarshalIndent(summary, "", "  ")
		_ = os.WriteFile(filepath.Join(dir, "result.json"), append(b, '\n'), 0600)
	}()
	small, large := pcPayload(pcSmall), pcPayload(pcLarge)
	listener, e := net.Listen("tcp4", "10.203.0.2:0")
	if e != nil {
		t.Fatal(e)
	}
	var handlerErrors atomic.Int64
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		var want []byte
		switch n {
		case pcSmall:
			want = small
		case pcLarge:
			want = large
		default:
			http.Error(w, "bad size", 400)
			return
		}
		if r.Method == http.MethodPost {
			got, readErr := io.ReadAll(io.LimitReader(r.Body, int64(n+1)))
			if err != nil || readErr != nil || !bytes.Equal(got, want) {
				handlerErrors.Add(1)
				http.Error(w, "upload mismatch", 400)
				return
			}
			uploads.Add(1)
			w.Header().Set("Content-Length", "2")
			_, _ = w.Write([]byte("OK"))
			return
		}
		if r.Method != http.MethodGet || r.ContentLength > 0 {
			http.Error(w, "bodyless GET only", 400)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(n))
		if written, err := w.Write(want); err == nil && written == n {
			downloads.Add(1)
		}
	})}
	go func() { _ = httpServer.Serve(listener) }()
	defer httpServer.Close()
	target := listener.Addr().(*net.TCPAddr)
	echo, e := net.ListenPacket("udp4", "10.203.0.2:0")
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
	// Server port is independent of the client namespace; reserve random local
	// TCP+UDP availability and fail rather than retry a scenario if it conflicts.
	port := bridgeFreePort(t)
	tlsServer := map[string]any{"enabled": true, "certificate_path": cert, "key_path": key}
	inbound := map[string]any{"type": protocol, "listen": "10.203.0.1", "listen_port": port, "tls": tlsServer}
	const uuid = "11111111-1111-4111-8111-111111111111"
	q := url.Values{"sni": {"localhost"}}
	address := "10.203.0.1:" + strconv.Itoa(port)
	link := ""
	switch protocol {
	case "tuic":
		tlsServer["alpn"] = []string{"h3"}
		inbound["users"] = []any{map[string]any{"uuid": uuid, "password": pcPass}}
		q.Set("alpn", "h3")
		q.Set("congestion_control", "cubic")
		link = "tuic://" + uuid + ":" + pcPass + "@" + address + "?" + q.Encode()
	case "anytls":
		inbound["users"] = []any{map[string]any{"password": pcPass}}
		link = "anytls://" + pcPass + "@" + address + "?" + q.Encode()
	case "vless":
		inbound["users"] = []any{map[string]any{"uuid": uuid}}
		q.Set("security", "tls")
		q.Set("type", "tcp")
		q.Set("encryption", "none")
		q.Set("insecure", "1")
		link = "vless://" + uuid + "@" + address + "?" + q.Encode()
	}
	serverCfg := bridgeJSON(t, map[string]any{"log": map[string]any{"level": "warn"}, "inbounds": []any{inbound}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}})
	stopVPN, vpnPID := pcStart(t, sb, false, serverCfg, "vpn-server", dir, prefix)
	parsed, e := links.Parse(link)
	if e != nil || len(parsed) != 1 {
		t.Fatalf("parse: %v count=%d", e, len(parsed))
	}
	server := parsed[0]
	if server.Unsupported != "" || server.Core != model.CoreSingbox {
		t.Fatalf("expected parsed singbox control: core=%s unsupported=%s", server.Core, server.Unsupported)
	}
	var outbound map[string]any
	if e = json.Unmarshal(server.SingBox, &outbound); e != nil {
		t.Fatal(e)
	}
	tlsClient, ok := outbound["tls"].(map[string]any)
	if !ok || tlsClient["enabled"] != true {
		t.Fatal("actual TLS required")
	}
	if protocol == "vless" {
		if tlsClient["insecure"] != true || len(server.Notes) == 0 {
			t.Fatal("VLESS insecure=1 selection must remain visible in parsed notes")
		}
		t.Logf("VLESS explicit insecure=1 branch; own TLS server; visible parsed notes: %v", server.Notes)
	} else {
		if tlsClient["insecure"] == true {
			t.Fatal("CA controls must verify TLS")
		}
		chain, e := os.ReadFile(cert)
		if e != nil {
			t.Fatal(e)
		}
		_, ca := pem.Decode(chain)
		if len(ca) == 0 {
			t.Fatal("own CA absent")
		}
		tlsClient["certificate"] = []string{string(ca)}
		server.SingBox = bridgeJSON(t, outbound)
	}
	bridgePort := bridgeFreePort(t)
	cfg, e := Build(Input{Server: server, SocksPort: bridgePort, User: pcUser, Pass: pcPass, Settings: model.Settings{Mode: "proxy"}})
	if e != nil {
		t.Fatal(e)
	}
	_, sbPID := pcStart(t, sb, false, cfg, "singbox-client", dir, nil)
	bridgeWaitTCP(t, bridgePort)
	for _, creds := range [][2]string{{"", ""}, {pcUser, "incorrect"}} {
		c, err := bridgeSOCKS(bridgePort, creds[0], creds[1])
		if err == nil {
			c.Close()
			t.Fatal("bridge accepted missing/wrong SOCKS auth")
		}
	}
	authRejected = true
	proxyServer, e := Bridge(server, bridgePort, pcUser, pcPass)
	if e != nil {
		t.Fatal(e)
	}
	socksPort, httpPort := bridgeFreePort(t), bridgeFreePort(t)
	mainCfg, e := xrayconf.Build(xrayconf.Input{Server: proxyServer, SocksPort: socksPort, HTTPPort: httpPort, User: pcUser, Pass: pcPass,
		Settings: model.Settings{Mode: "proxy"}, Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Persistent controls force VPN","GlobalProxy":"true","ProxyIp":["10.203.0.2"],"DomainStrategy":"AsIs"}`)}})
	if e != nil {
		t.Fatal(e)
	}
	_, xrPID := pcStart(t, xr, true, mainCfg, "xray-main", dir, nil)
	bridgeWaitTCP(t, socksPort)
	processIDs = map[string]int{"vpn-server": vpnPID, "singbox-client": sbPID, "xray-main": xrPID}
	identities := map[string]string{}
	for name, pid := range processIDs {
		identities[name] = pcProcessIdentity(t, pid)
	}
	udpPayload := pcPayload(1232)
	if e = bridgeUDP(socksPort, pcUser, pcPass, echo.LocalAddr().(*net.UDPAddr), udpPayload); e != nil {
		t.Fatalf("RED REQUIRED CONTROL UDP before: %v", e)
	}
	udpDone++
	t.Log("UDP before: exact 1232 bytes; missing/wrong authenticated bridge SOCKS rejected")
	c, e := pcOpen(socksPort, target)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	reader := bufio.NewReader(c)
	for _, method := range []string{"GET", "POST"} {
		for i := 1; i <= 10; i++ {
			if e = pcRequest(c, reader, target, method, small); e != nil {
				t.Fatalf("RED REQUIRED CONTROL sequential %s %d/10 bytes=%d: %v", method, i, pcSmall, e)
			}
			if method == "GET" {
				seqDown++
			} else {
				seqUp++
			}
			t.Logf("verified sequential %s %d/10 bytes=%d on same persistent HTTP connection", method, i, pcSmall)
		}
	}
	for _, method := range []string{"GET", "POST"} {
		if e = pcRequest(c, reader, target, method, large); e != nil {
			t.Fatalf("RED REQUIRED CONTROL single %s bytes=%d: %v", method, pcLarge, e)
		}
		if method == "GET" {
			largeDown++
		} else {
			largeUp++
		}
		t.Logf("verified single %s bytes=%d same persistent connection", method, pcLarge)
	}
	c.Close()
	var wg sync.WaitGroup
	errors := make(chan error, 4)
	gate := make(chan struct{})
	ready := make(chan struct{}, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := pcOpen(socksPort, target)
			ready <- struct{}{}
			<-gate
			if err != nil {
				errors <- err
				return
			}
			defer conn.Close()
			r := bufio.NewReader(conn)
			for _, method := range []string{"GET", "POST"} {
				if err = pcRequest(conn, r, target, method, small); err != nil {
					errors <- err
					return
				}
			}
		}()
	}
	for i := 0; i < 4; i++ {
		<-ready
	}
	close(gate)
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Fatalf("RED REQUIRED CONTROL four parallel: %v", err)
	}
	parallelDone = 4
	t.Logf("four parallel connections: exact %d bytes each direction per connection", pcSmall)
	if e = bridgeUDP(socksPort, pcUser, pcPass, echo.LocalAddr().(*net.UDPAddr), udpPayload); e != nil {
		t.Fatalf("RED REQUIRED CONTROL UDP after: %v", e)
	}
	udpDone++
	if handlerErrors.Load() != 0 || downloads.Load() != 15 || uploads.Load() != 15 {
		t.Fatalf("target verification counts down=%d up=%d errors=%d", downloads.Load(), uploads.Load(), handlerErrors.Load())
	}
	for name, pid := range processIDs {
		if pcProcessIdentity(t, pid) != identities[name] {
			t.Fatalf("RED REQUIRED CONTROL %s process lifetime changed pid=%d", name, pid)
		}
		t.Logf("verified one-start process lifetime %s pid=%d start_ticks=%s", name, pid, identities[name])
	}
	stableLifetimes = true
	stopVPN()
	conn, err := pcOpen(socksPort, target)
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		err = pcRequestTimeout(conn, bufio.NewReader(conn), target, "GET", small, 3*time.Second)
		conn.Close()
	}
	if err == nil {
		t.Fatal("RED REQUIRED CONTROL stopped server still delivered HTTP")
	}
	stoppedTCP = true
	if e = bridgeUDP(socksPort, pcUser, pcPass, echo.LocalAddr().(*net.UDPAddr), udpPayload); e == nil {
		t.Fatal("RED REQUIRED CONTROL stopped server still delivered UDP")
	}
	stoppedUDP = true
	t.Log("UDP after: exact 1232 bytes; stopped-server TCP and UDP rejected; one long-lived client/server/Xray chain, no process restarts")
	success = true
}

func pcOpen(port int, target *net.TCPAddr) (net.Conn, error) {
	c, e := bridgeSOCKS(port, pcUser, pcPass)
	if e != nil {
		return nil, e
	}
	if _, _, e = bridgeSOCKSRequest(c, 1, target.IP.String(), target.Port); e != nil {
		c.Close()
		return nil, e
	}
	_ = c.SetDeadline(time.Time{}) // discard helper's absolute three-second deadline
	return c, nil
}

func pcRequest(c net.Conn, r *bufio.Reader, target *net.TCPAddr, method string, payload []byte) error {
	return pcRequestTimeout(c, r, target, method, payload, 30*time.Second)
}
func pcRequestTimeout(c net.Conn, r *bufio.Reader, target *net.TCPAddr, method string, payload []byte, timeout time.Duration) error {
	if e := c.SetDeadline(time.Now().Add(timeout)); e != nil {
		return e
	} // reset per request
	var body io.Reader
	if method == "POST" {
		body = bytes.NewReader(payload)
	}
	req, e := http.NewRequest(method, "http://"+target.String()+"/?n="+strconv.Itoa(len(payload)), body)
	if e != nil {
		return e
	}
	if e = req.Write(c); e != nil {
		return e
	}
	response, e := http.ReadResponse(r, req)
	if e != nil {
		return e
	}
	defer response.Body.Close()
	want := payload
	if method == "POST" {
		want = []byte("OK")
	}
	got, e := io.ReadAll(io.LimitReader(response.Body, int64(len(want)+1)))
	if e != nil {
		return e
	}
	if response.StatusCode != 200 || !bytes.Equal(got, want) || response.Close {
		return fmt.Errorf("HTTP %d bytes=%d expected=%d close=%v", response.StatusCode, len(got), len(want), response.Close)
	}
	return nil
}

// Prefix only the own server, never the client or HTTP/UDP fixture. Configs and
// ephemeral private keys stay in t.TempDir and are never exported as evidence.
func pcStart(t *testing.T, bin string, xray bool, cfg []byte, name, dir string, prefix []string) (func(), int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+".json")
	if e := os.WriteFile(path, cfg, 0600); e != nil {
		t.Fatal(e)
	}
	check, run := []string{"check", "-c", path}, []string{"run", "-c", path}
	if xray {
		check = []string{"run", "-test", "-config", path}
		run = []string{"run", "-config", path}
	}
	command := func(args []string) *exec.Cmd {
		argv := append(append([]string{}, prefix...), bin)
		argv = append(argv, args...)
		return exec.Command(argv[0], argv[1:]...)
	}
	if b, e := command(check).CombinedOutput(); e != nil {
		t.Fatalf("%s config invalid: %v %s", name, e, b)
	}
	log, e := os.Create(filepath.Join(dir, name+".log"))
	if e != nil {
		t.Fatal(e)
	}
	cmd := command(run)
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		log.Close()
		t.Fatal(e)
	}
	t.Logf("%s started pid=%d server_namespace=%v", name, cmd.Process.Pid, len(prefix) > 0)
	var once sync.Once
	stop := func() { once.Do(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() }) }
	t.Cleanup(stop)
	return stop, cmd.Process.Pid
}

// Linux proc start-time identity rejects PID reuse and zombie/exited cores.
// Together with exactly one exec.Start per core this proves one process lifetime
// across all sequential, large, parallel and UDP traffic, not fresh-pair trials.
func pcProcessIdentity(t *testing.T, pid int) string {
	t.Helper()
	b, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if e != nil {
		t.Fatalf("RED REQUIRED CONTROL core exited pid=%d: %v", pid, e)
	}
	end := strings.LastIndex(string(b), ")")
	if end < 0 {
		t.Fatal("invalid Linux process stat")
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		t.Fatalf("RED REQUIRED CONTROL core not alive pid=%d", pid)
	}
	return fields[19]
}
