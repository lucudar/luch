//go:build linux

// Command lab starts a local test bench for the client: three Xray servers on 127.0.0.1
// (A Reality behind a relay that can freeze connections after 16 KB or play DPI on whole
// TLS ClientHellos, B XHTTP+Reality, C Reality), a payload server they all redirect to,
// and a subscription URL. No foreign servers or keys are involved.
//
//	go run ./cmd/lab -xray /path/to/xray -control 127.0.0.1:7999
//
// Control: GET /freeze?on=1|0, /dpi?on=1|0, /info. Prints the info JSON on start.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const uuid = "33333333-3333-4333-8333-333333333333"

type relay struct {
	ln        net.Listener
	target    string
	frozen    atomic.Bool
	dpi       atomic.Bool
	down      atomic.Int64
	condemned atomic.Int64
}

func (f *relay) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			s, err := net.Dial("tcp", f.target)
			if err != nil {
				return
			}
			defer s.Close()
			var doomed atomic.Bool
			go func() {
				if f.dpi.Load() {
					first := make([]byte, 16<<10)
					n, _ := c.Read(first)
					if n >= 300 && first[0] == 0x16 {
						doomed.Store(true)
						f.condemned.Add(1)
					}
					s.Write(first[:n])
				}
				io.Copy(s, c)
				s.(*net.TCPConn).CloseWrite()
			}()
			buf := make([]byte, 4096)
			var sent int64
			for {
				n, err := s.Read(buf)
				if n > 0 {
					chunk := buf[:n]
					if f.frozen.Load() || doomed.Load() {
						if sent >= 16<<10 {
							io.Copy(io.Discard, s)
							return
						}
						if sent+int64(n) > 16<<10 {
							chunk = chunk[:16<<10-sent]
						}
					}
					w, werr := c.Write(chunk)
					sent += int64(w)
					f.down.Add(int64(w))
					if werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func main() {
	xray := flag.String("xray", "xray", "xray binary")
	control := flag.String("control", "127.0.0.1:7999", "control address")
	singbox := flag.String("singbox", "", "sing-box binary: adds server D (AnyTLS, self-signed, only sing-box can reach it)")
	flag.Parse()

	payload := make([]byte, 4<<20)
	rand.Read(payload)
	blobLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(blobLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 131072
		if v, err := strconv.Atoi(r.URL.Query().Get("bytes")); err == nil && v > 0 && v <= len(payload) {
			n = v
		}
		if rg := r.Header.Get("Range"); strings.HasPrefix(rg, "bytes=0-") {
			if e, err := strconv.Atoi(strings.TrimPrefix(rg, "bytes=0-")); err == nil && e+1 < n {
				n = e + 1
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.Write(payload[:n])
	}))

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	hsLn, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	go http.Serve(hsLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pbk := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	pvk := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	reality := func(port int, network, sid string) map[string]any {
		users := []any{map[string]any{"id": uuid, "flow": "xtls-rprx-vision"}}
		ss := map[string]any{"network": network, "security": "reality", "realitySettings": map[string]any{
			"target": hsLn.Addr().String(), "serverNames": []string{"localhost"}, "privateKey": pvk, "shortIds": []string{sid}}}
		if network == "xhttp" {
			users = []any{map[string]any{"id": uuid}}
			ss["xhttpSettings"] = map[string]any{"path": "/x"}
		}
		return map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "vless",
			"settings": map[string]any{"decryption": "none", "users": users}, "streamSettings": ss}
	}
	pA, pB, pC := freePort(), freePort(), freePort()
	cfg := map[string]any{"log": map[string]any{"loglevel": "warning"},
		"inbounds": []any{reality(pA, "raw", "aaaa1111"), reality(pB, "xhttp", "bbbb2222"), reality(pC, "raw", "cccc3333")},
		"outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
			"redirect": blobLn.Addr().String(), "firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}}}}
	b, _ := json.Marshal(cfg)
	cmd := exec.Command(*xray, "run", "-format", "json", "-c", "stdin:")
	cmd.Stdin = strings.NewReader(string(b))
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		log.Fatal(err)
	}
	defer cmd.Process.Kill()

	ports := map[string]int{"A": pA, "B": pB, "C": pC}
	if *singbox != "" {
		pD := freePort()
		dir, _ := os.MkdirTemp("", "luch-lab-*")
		kb, _ := x509.MarshalECPrivateKey(key)
		certPath, keyPath := dir+"/cert.pem", dir+"/key.pem"
		os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
		_, bp, _ := net.SplitHostPort(blobLn.Addr().String())
		bport, _ := strconv.Atoi(bp)
		scfg := map[string]any{"log": map[string]any{"level": "warn"},
			"inbounds": []any{map[string]any{"type": "anytls", "tag": "in", "listen": "127.0.0.1", "listen_port": pD,
				"users": []any{map[string]any{"name": "lab", "password": uuid}},
				"tls":   map[string]any{"enabled": true, "server_name": "localhost", "certificate_path": certPath, "key_path": keyPath}}},
			"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
			"route":     map[string]any{"rules": []any{map[string]any{"inbound": []string{"in"}, "action": "route-options", "override_address": "127.0.0.1", "override_port": bport}}, "final": "direct"}}
		sb, _ := json.Marshal(scfg)
		sc := exec.Command(*singbox, "run", "-c", "stdin")
		sc.Stdin = strings.NewReader(string(sb))
		sc.Stdout, sc.Stderr = os.Stderr, os.Stderr
		sc.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		if err := sc.Start(); err != nil {
			log.Fatal(err)
		}
		defer sc.Process.Kill()
		ports["D"] = pD
	}
	relays := map[string]*relay{}
	for name, port := range ports {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		relays[name] = &relay{ln: l, target: "127.0.0.1:" + strconv.Itoa(port)}
		go relays[name].serve()
	}
	rport := func(n string) int { return relays[n].ln.Addr().(*net.TCPAddr).Port }
	link := func(port int, typ, sid, name string, flow bool) string {
		q := "security=reality&type=" + typ + "&sni=localhost&fp=chrome&pbk=" + pbk + "&sid=" + sid
		if flow {
			q += "&flow=xtls-rprx-vision"
		}
		if typ == "xhttp" {
			q += "&path=%2Fx"
		}
		return "vless://" + uuid + "@127.0.0.1:" + strconv.Itoa(port) + "?" + q + "#" + name
	}
	sub := strings.Join([]string{
		// Names like real subscriptions: emoji flag, brackets, 60+ characters, one without a country.
		link(rport("A"), "tcp", "aaaa1111", url.PathEscape("🇳🇱 Нидерланды · Амстердам (A) | VLESS Reality Vision [Premium] до 1 Гбит/с"), true),
		link(rport("B"), "xhttp", "bbbb2222", url.PathEscape("🇩🇪 Германия, Франкфурт-на-Майне (B) — XHTTP через CDN [резерв для мобильных сетей]"), false),
		link(rport("C"), "tcp", "cccc3333", url.PathEscape("Запасной сервер (C) для обхода белых списков, страна не указана 🚀"), true),
	}, "\n")
	if relays["D"] != nil {
		// Self-signed certificate with verification off in the link: Xray refuses it, the
		// parser gives the server to sing-box (Server.core = "singbox").
		sub += "\nanytls://" + uuid + "@127.0.0.1:" + strconv.Itoa(rport("D")) + "?sni=localhost&insecure=1#" + url.PathEscape("🇫🇮 Финляндия (D) | AnyTLS через sing-box")
	}
	subLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(subLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("profile-title", "base64:"+base64.StdEncoding.EncodeToString([]byte("Лаборатория")))
		w.Header().Set("subscription-userinfo", "upload=104857600; download=3221225472; total=107374182400; expire="+strconv.FormatInt(time.Now().Add(30*24*time.Hour).Unix(), 10))
		w.Header().Set("profile-update-interval", "12")
		w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(sub))))
	}))
	info := map[string]any{"sub": "http://" + subLn.Addr().String() + "/sub", "probeURL": "http://203.0.113.80/blob?bytes={bytes}",
		"control": "http://" + *control, "xrayPID": cmd.Process.Pid}
	mux := http.NewServeMux()
	pick := func(r *http.Request) []string {
		if s := r.URL.Query().Get("srv"); s != "" {
			return strings.Split(s, ",")
		}
		return []string{"A", "B", "C", "D"}
	}
	mux.HandleFunc("/freeze", func(w http.ResponseWriter, r *http.Request) {
		for _, n := range pick(r) {
			if rl := relays[n]; rl != nil {
				rl.frozen.Store(r.URL.Query().Get("on") == "1")
				fmt.Fprintf(w, "freeze %s=%v ", n, rl.frozen.Load())
			}
		}
	})
	mux.HandleFunc("/dpi", func(w http.ResponseWriter, r *http.Request) {
		for _, n := range pick(r) {
			if rl := relays[n]; rl != nil {
				rl.dpi.Store(r.URL.Query().Get("on") == "1")
				fmt.Fprintf(w, "dpi %s=%v ", n, rl.dpi.Load())
			}
		}
	})
	mux.HandleFunc("/info", func(w http.ResponseWriter, r *http.Request) {
		st := map[string]any{}
		for n, rl := range relays {
			st[n] = map[string]any{"downBytes": rl.down.Load(), "condemned": rl.condemned.Load(), "frozen": rl.frozen.Load(), "dpi": rl.dpi.Load()}
		}
		info["relays"] = st
		json.NewEncoder(w).Encode(info)
	})
	j, _ := json.Marshal(info)
	fmt.Println(string(j))
	log.Fatal(http.ListenAndServe(*control, mux))
}
