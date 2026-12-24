package xrayconf

// Permanent opt-in native Linux direct-Xray controls. Ordinary go test does not
// download cores, create namespaces, or contact any external VPN/TLS endpoint.
// run-xray-controls-veth.sh supplies the two isolated MTU-1500 namespaces.
import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"luch/internal/links"
	"luch/internal/model"
)

const dcSmall = 557056
const dcLarge = 20 * 1024 * 1024
const dcUser = "control"
const dcPass = "own-local-control-password"

type dcResult struct {
	Protocol                    string `json:"protocol"`
	Passed                      bool   `json:"passed"`
	ClientPID                   int    `json:"client_pid"`
	ServerPID                   int    `json:"server_pid"`
	SequentialDownloads         int    `json:"sequential_downloads_checked"`
	SequentialUploads           int    `json:"sequential_uploads_checked"`
	SequentialBytes             int    `json:"sequential_bytes_each"`
	LargeDownloads              int    `json:"large_downloads_checked"`
	LargeUploads                int    `json:"large_uploads_checked"`
	LargeBytes                  int    `json:"large_bytes_each"`
	ParallelConnections         int    `json:"parallel_connections_checked"`
	ParallelBytes               int    `json:"parallel_bytes_each_direction"`
	UDPBefore                   int    `json:"udp_before_bytes_checked"`
	UDPAfter                    int    `json:"udp_after_bytes_checked"`
	WrongAuth                   bool   `json:"wrong_socks_auth_rejected"`
	StoppedTCP                  bool   `json:"stopped_server_tcp_rejected"`
	StoppedUDP                  bool   `json:"stopped_server_udp_rejected"`
	SequentialTargetConnections int64  `json:"sequential_target_tcp_connections"`
}

func TestPersistentDirectControls(t *testing.T) {
	if os.Getenv("XRAY_PERSISTENT_CONTROLS") != "1" {
		t.Skip("opt-in: run run-xray-controls-veth.sh with XRAY_BIN; no automatic downloads")
	}
	if runtime.GOOS != "linux" {
		t.Fatal("native Linux namespace control only; Windows is unverified")
	}
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Fatal("XRAY_BIN must name the externally verified official Xray 26.12.22 binary")
	}
	var prefix []string
	if err := json.Unmarshal([]byte(os.Getenv("XRAY_CONTROL_SERVER_PREFIX")), &prefix); err != nil || len(prefix) != 4 || prefix[0] != "ip" || prefix[1] != "netns" || prefix[2] != "exec" {
		t.Fatal("XRAY_CONTROL_SERVER_PREFIX must be [\"ip\",\"netns\",\"exec\",\"server-namespace\"]")
	}
	if os.Getenv("XRAY_CONTROL_CLIENT_IP") != "10.203.0.2" || os.Getenv("XRAY_CONTROL_SERVER_IP") != "10.203.0.1" {
		t.Fatal("runner must supply client 10.203.0.2 and server 10.203.0.1 on veth MTU 1500")
	}
	for _, protocol := range []string{"hysteria2", "reality"} {
		t.Run(protocol, func(t *testing.T) { dcScenario(t, bin, prefix, protocol) })
	}
}

func dcScenario(t *testing.T, bin string, prefix []string, protocol string) {
	t.Helper()
	result := dcResult{Protocol: protocol, SequentialBytes: dcSmall, LargeBytes: dcLarge, ParallelBytes: dcSmall}
	t.Cleanup(func() {
		result.Passed = !t.Failed()
		b, _ := json.MarshalIndent(result, "", "  ")
		t.Logf("CHECKED_RESULT %s", b)
		if dir := os.Getenv("XRAY_CONTROL_EVIDENCE"); dir != "" {
			if err := os.WriteFile(filepath.Join(dir, protocol+"-result.json"), append(b, '\n'), 0644); err != nil {
				t.Error(err)
			}
		}
	})
	payload := make([]byte, dcLarge)
	for i := range payload {
		payload[i] = byte((i*31 + i/251 + 17) % 256)
	}
	var targetConnections atomic.Int64
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.URL.Query().Get("n"))
		if err != nil || (n != dcSmall && n != dcLarge) {
			http.Error(w, "bad size", 400)
			return
		}
		switch r.Method {
		case "GET":
			// Downloads are genuinely bodyless requests.
			if r.ContentLength != 0 {
				http.Error(w, "GET body forbidden", 400)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(n))
			_, _ = w.Write(payload[:n])
		case "POST":
			if r.ContentLength != int64(n) {
				http.Error(w, "bad content length", 400)
				return
			}
			got, e := io.ReadAll(io.LimitReader(r.Body, int64(n+1)))
			if e != nil || !bytes.Equal(got, payload[:n]) {
				http.Error(w, "upload mismatch", 400)
				return
			}
			// A small ACK, never an upload echo.
			w.Header().Set("Content-Length", "3")
			_, _ = w.Write([]byte("ok\n"))
		default:
			http.Error(w, "bad method", 405)
		}
	}))
	_ = target.Listener.Close()
	listener, err := net.Listen("tcp4", "10.203.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	target.Listener = listener
	target.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			targetConnections.Add(1)
		}
	}
	target.Start()
	defer target.Close()
	targetPort := listener.Addr().(*net.TCPAddr).Port
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.203.0.2")})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, addr, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], addr)
		}
	}()
	dir := t.TempDir()
	certPath, keyPath, tlsCert := testCertificate(t, dir)
	// REALITY's destination is an owned TLS 1.3/HTTP2 endpoint on the
	// client namespace, reachable by the server over the very same veth.
	handshake := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	_ = handshake.Listener.Close()
	handshake.Listener, err = net.Listen("tcp4", "10.203.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	handshake.EnableHTTP2 = true
	handshake.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS13}
	handshake.StartTLS()
	defer handshake.Close()
	const vpnPort = 24443
	const id = "11111111-1111-4111-8111-111111111111"
	tlsSettings := map[string]any{"alpn": []string{"h3"}, "certificates": []any{map[string]any{"certificateFile": certPath, "keyFile": keyPath}}}
	proto := "hysteria"
	settings := map[string]any{"version": 2, "users": []any{map[string]any{"auth": "own-local-hy2-password"}}}
	stream := map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": tlsSettings, "hysteriaSettings": map[string]any{"version": 2}}
	link := fmt.Sprintf("hy2://own-local-hy2-password@10.203.0.1:%d?sni=localhost#OwnHY2", vpnPort)
	if protocol == "reality" {
		private, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		pub := base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes())
		priv := base64.RawURLEncoding.EncodeToString(private.Bytes())
		proto = "vless"
		settings = map[string]any{"decryption": "none", "users": []any{map[string]any{"id": id, "flow": "xtls-rprx-vision"}}}
		stream = map[string]any{"network": "raw", "security": "reality", "realitySettings": map[string]any{"target": handshake.Listener.Addr().String(), "serverNames": []string{"localhost"}, "privateKey": priv, "shortIds": []string{"aabbccdd"}}}
		link = fmt.Sprintf("vless://%s@10.203.0.1:%d?security=reality&type=tcp&sni=localhost&fp=chrome&pbk=%s&sid=aabbccdd&flow=xtls-rprx-vision#OwnReality", id, vpnPort, pub)
	}
	serverConfig := map[string]any{
		"log":       map[string]any{"loglevel": "error"},
		"inbounds":  []any{map[string]any{"listen": "10.203.0.1", "port": vpnPort, "protocol": proto, "settings": settings, "streamSettings": stream}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{"firewall": []any{map[string]any{"action": "allow", "ip": []string{"10.203.0.2/32"}}}}}},
	}
	serverData, err := json.Marshal(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	stopServer, serverPID := dcStartCore(t, bin, prefix, serverData, protocol+"-server")
	result.ServerPID = serverPID
	servers, err := links.Parse(link)
	if err != nil || len(servers) != 1 {
		t.Fatalf("links.Parse: %v, count=%d", err, len(servers))
	}
	server := servers[0]
	if server.Unsupported != "" {
		t.Fatal(server.Unsupported)
	}
	if server.Core == model.CoreSingbox {
		t.Fatal("control must use Xray directly, never a sing-box bridge")
	}
	if protocol == "hysteria2" {
		var out map[string]any
		if err := json.Unmarshal(server.Outbound, &out); err != nil {
			t.Fatal(err)
		}
		// Trust only our generated local certificate, with normal name verification.
		object(object(out, "streamSettings"), "tlsSettings")["certificates"] = []any{map[string]any{"usage": "verify", "certificateFile": certPath}}
		server.Outbound, err = json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
	}
	socksPort := freePort(t)
	clientConfig, err := Build(Input{Server: server, SocksPort: socksPort, User: dcUser, Pass: dcPass,
		Settings: model.Settings{Mode: "proxy"}, Profile: model.RoutingProfile{Raw: json.RawMessage(`{"Name":"Owned direct control","GlobalProxy":"true","ProxyIp":["10.203.0.2"],"DomainStrategy":"AsIs"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	_, result.ClientPID = dcStartCore(t, bin, nil, clientConfig, protocol+"-client")
	dcWait(t, socksPort)
	if c, err := dcSOCKS(socksPort, dcUser, "wrong-password"); err == nil {
		c.Close()
		t.Fatal("wrong SOCKS credentials accepted")
	}
	result.WrongAuth = true
	t.Log("CHECKED wrong SOCKS auth rejected")
	udpPayload := payload[:1232]
	if err := dcUDP(socksPort, echo.LocalAddr().(*net.UDPAddr), udpPayload); err != nil {
		t.Fatalf("UDP before: %v", err)
	}
	result.UDPBefore = len(udpPayload)
	t.Log("CHECKED UDP before exact 1232 bytes")
	// One CONNECT + persistent HTTP/1.1 connection for all sequential and
	// large requests. dcExchange resets the deadline on EVERY request.
	conn, err := dcConnect(socksPort, targetPort)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for i := 0; i < 10; i++ {
		if err := dcExchange(conn, reader, "GET", payload[:dcSmall], targetPort); err != nil {
			t.Fatalf("sequential download %d: %v", i+1, err)
		}
		result.SequentialDownloads++
		t.Logf("CHECKED sequential download %d/10 exact %d bytes", i+1, dcSmall)
	}
	for i := 0; i < 10; i++ {
		if err := dcExchange(conn, reader, "POST", payload[:dcSmall], targetPort); err != nil {
			t.Fatalf("sequential upload %d: %v", i+1, err)
		}
		result.SequentialUploads++
		t.Logf("CHECKED sequential upload %d/10 exact %d bytes ACK=3", i+1, dcSmall)
	}
	result.SequentialTargetConnections = targetConnections.Load()
	if result.SequentialTargetConnections != 1 {
		t.Fatalf("persistent sequential traffic opened %d target connections, want 1", result.SequentialTargetConnections)
	}
	if err := dcExchange(conn, reader, "GET", payload, targetPort); err != nil {
		t.Fatalf("20MiB download: %v", err)
	}
	result.LargeDownloads++
	t.Logf("CHECKED single download exact %d bytes", dcLarge)
	if err := dcExchange(conn, reader, "POST", payload, targetPort); err != nil {
		t.Fatalf("20MiB upload: %v", err)
	}
	result.LargeUploads++
	t.Logf("CHECKED single upload exact %d bytes ACK=3", dcLarge)
	// Establish all four independent connections before releasing requests.
	parallel := make([]net.Conn, 4)
	for i := range parallel {
		parallel[i], err = dcConnect(socksPort, targetPort)
		if err != nil {
			t.Fatalf("parallel CONNECT %d: %v", i+1, err)
		}
		defer parallel[i].Close()
	}
	start := make(chan struct{})
	results := make(chan error, 4)
	for _, c := range parallel {
		go func(c net.Conn) {
			<-start
			r := bufio.NewReader(c)
			if e := dcExchange(c, r, "GET", payload[:dcSmall], targetPort); e != nil {
				results <- e
				return
			}
			results <- dcExchange(c, r, "POST", payload[:dcSmall], targetPort)
		}(c)
	}
	close(start)
	for range parallel {
		if e := <-results; e != nil {
			t.Fatalf("parallel transfer: %v", e)
		}
		result.ParallelConnections++
	}
	t.Logf("CHECKED %d parallel connections each exact download+upload %d bytes", result.ParallelConnections, dcSmall)
	if err := dcUDP(socksPort, echo.LocalAddr().(*net.UDPAddr), udpPayload); err != nil {
		t.Fatalf("UDP after: %v", err)
	}
	result.UDPAfter = len(udpPayload)
	t.Log("CHECKED UDP after exact 1232 bytes")
	stopServer()
	// Check the already-open HTTP stream as well as a fresh SOCKS CONNECT.
	if err := dcExchange(conn, reader, "GET", payload[:dcSmall], targetPort); err == nil {
		t.Fatal("existing HTTP connection bypassed stopped VPN server")
	}
	fresh, err := dcConnect(socksPort, targetPort)
	if err == nil {
		err = dcExchange(fresh, bufio.NewReader(fresh), "GET", payload[:dcSmall], targetPort)
		fresh.Close()
	}
	if err == nil {
		t.Fatal("new HTTP connection bypassed stopped VPN server")
	}
	result.StoppedTCP = true
	if err := dcUDP(socksPort, echo.LocalAddr().(*net.UDPAddr), udpPayload); err == nil {
		t.Fatal("UDP bypassed stopped VPN server")
	}
	result.StoppedUDP = true
	t.Log("CHECKED stopped-server negatives: existing+new TCP and UDP rejected")
}

func dcStartCore(t *testing.T, bin string, prefix []string, data []byte, name string) (func(), int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+".json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	command := func(args ...string) *exec.Cmd {
		full := append(append([]string{}, prefix...), bin)
		full = append(full, args...)
		return exec.Command(full[0], full[1:]...)
	}
	if out, err := command("run", "-test", "-config", path).CombinedOutput(); err != nil {
		t.Fatalf("%s config validation: %v\n%s", name, err, out)
	}
	logDir := os.Getenv("XRAY_CONTROL_EVIDENCE")
	if logDir == "" {
		logDir = t.TempDir()
	}
	log, err := os.Create(filepath.Join(logDir, name+".log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := command("run", "-config", path)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() }) }
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			b, _ := os.ReadFile(log.Name())
			t.Logf("%s core log:\n%s", name, b)
		}
	})
	t.Logf("STARTED %s pid=%d (one process; no restart/retry)", name, cmd.Process.Pid)
	return stop, cmd.Process.Pid
}

func dcWait(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("Xray client SOCKS listener did not become ready")
}

func dcSOCKS(port int, user, pass string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = c.Write([]byte{5, 1, 2}); err != nil {
		return nil, err
	}
	var b [2]byte
	if _, err = io.ReadFull(c, b[:]); err != nil {
		return nil, err
	}
	if b != [2]byte{5, 2} {
		return nil, fmt.Errorf("SOCKS password method rejected")
	}
	auth := append([]byte{1, byte(len(user))}, []byte(user)...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, []byte(pass)...)
	if _, err = c.Write(auth); err != nil {
		return nil, err
	}
	if _, err = io.ReadFull(c, b[:]); err != nil {
		return nil, err
	}
	if b != [2]byte{1, 0} {
		return nil, fmt.Errorf("SOCKS password rejected")
	}
	ok = true
	return c, nil
}

func dcRequest(c net.Conn, command byte, ip net.IP, port int) (net.IP, int, error) {
	req := append([]byte{5, command, 0, 1}, ip.To4()...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return nil, 0, err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return nil, 0, err
	}
	if head[0] != 5 || head[1] != 0 {
		return nil, 0, fmt.Errorf("SOCKS command %d rejected: %d", command, head[1])
	}
	size := 4
	if head[3] == 4 {
		size = 16
	} else if head[3] != 1 {
		return nil, 0, fmt.Errorf("unexpected SOCKS address family")
	}
	tail := make([]byte, size+2)
	if _, err := io.ReadFull(c, tail); err != nil {
		return nil, 0, err
	}
	return net.IP(tail[:size]), int(binary.BigEndian.Uint16(tail[size:])), nil
}

func dcConnect(socksPort, targetPort int) (net.Conn, error) {
	c, err := dcSOCKS(socksPort, dcUser, dcPass)
	if err != nil {
		return nil, err
	}
	if _, _, err = dcRequest(c, 1, net.ParseIP("10.203.0.2"), targetPort); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func dcExchange(c net.Conn, reader *bufio.Reader, method string, payload []byte, port int) error {
	// Request-scoped/reset, NOT the absolute handshake deadline of the old fixture.
	if err := c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	length := 0
	if method == "POST" {
		length = len(payload)
	}
	if _, err := fmt.Fprintf(c, "%s /?n=%d HTTP/1.1\r\nHost: 10.203.0.2:%d\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n", method, len(payload), port, length); err != nil {
		return err
	}
	if method == "POST" {
		if _, err := io.Copy(c, bytes.NewReader(payload)); err != nil {
			return err
		}
	}
	response, err := http.ReadResponse(reader, &http.Request{Method: method})
	if err != nil {
		return err
	}
	defer response.Body.Close()
	want := payload
	if method == "POST" {
		want = []byte("ok\n")
	}
	got, err := io.ReadAll(io.LimitReader(response.Body, int64(len(want)+1)))
	if err != nil {
		return err
	}
	if response.StatusCode != 200 || response.ContentLength != int64(len(want)) || !bytes.Equal(got, want) {
		return fmt.Errorf("%s exact payload mismatch status=%d got=%d want=%d", method, response.StatusCode, len(got), len(want))
	}
	if response.Close {
		return fmt.Errorf("server closed persistent HTTP connection")
	}
	return nil
}

func dcUDP(socksPort int, target *net.UDPAddr, payload []byte) error {
	c, err := dcSOCKS(socksPort, dcUser, dcPass)
	if err != nil {
		return err
	}
	defer c.Close()
	ip, port, err := dcRequest(c, 3, net.IPv4zero, 0)
	if err != nil {
		return err
	}
	if ip.IsUnspecified() {
		ip = net.ParseIP("127.0.0.1")
	}
	u, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		return err
	}
	defer u.Close()
	_ = u.SetDeadline(time.Now().Add(3 * time.Second))
	header := append([]byte{0, 0, 0, 1}, target.IP.To4()...)
	header = append(header, byte(target.Port>>8), byte(target.Port))
	request := append(append([]byte{}, header...), payload...)
	if _, err := u.Write(request); err != nil {
		return err
	}
	b := make([]byte, 65535)
	n, err := u.Read(b)
	if err != nil {
		return err
	}
	if !bytes.Equal(b[:n], request) {
		return fmt.Errorf("UDP exact endpoint/payload mismatch got=%d want=%d", n, len(request))
	}
	return nil
}
