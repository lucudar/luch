package xrayconf

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	"luch/internal/links"
)

func TestLocalServerIP033XHTTPDownload(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for separate XHTTP download identity proof")
	}
	certs := ip033Certificates(t)
	for _, extra := range []bool{false, true} {
		for _, distinct := range []bool{false, true} {
			t.Run(map[bool]string{false: "direct", true: "extra"}[extra]+"/"+map[bool]string{false: "same-host", true: "distinct-host"}[distinct], func(t *testing.T) {
				port := freePort(t)
				stopServer := ip033StartServer(t, bin, "vless", port,
					map[string]any{"decryption": "none", "users": []any{map[string]any{"id": ip033UUID}}},
					map[string]any{"network": "xhttp", "security": "none", "xhttpSettings": map[string]any{"path": "/own-download/"}})
				upstream := "http://127.0.0.1:" + strconv.Itoa(port)
				main, mainCalls := ip033Front(t, certs, certs.pair, ip033Host, upstream)
				downloadHost := ip033Host
				if distinct {
					downloadHost = ip033DownloadHost
				}
				download, downloadCalls := ip033Front(t, certs, certs.pair, downloadHost, upstream)
				newTLS := func() map[string]any {
					return map[string]any{"certificates": []any{map[string]any{"usage": "verify", "certificateFile": certs.ca}}}
				}
				down := map[string]any{
					"address": downloadHost, "port": download.Listener.Addr().(*net.TCPAddr).Port,
					"network": "xhttp", "security": "tls", "tlsSettings": newTLS(),
					"xhttpSettings": map[string]any{"path": "/own-download/"},
					"sockopt":       map[string]any{"domainStrategy": "UseIP"},
				}
				xhttp := map[string]any{"path": "/own-download/", "mode": "packet-up"}
				if extra {
					xhttp["extra"] = map[string]any{"downloadSettings": down}
				} else {
					xhttp["downloadSettings"] = down
				}
				out := map[string]any{
					"protocol": "vless", "settings": map[string]any{
						"address": ip033Host, "port": main.Listener.Addr().(*net.TCPAddr).Port, "id": ip033UUID, "encryption": "none",
					},
					"streamSettings": map[string]any{"network": "xhttp", "security": "tls", "tlsSettings": newTLS(), "xhttpSettings": xhttp},
				}
				raw, _ := json.Marshal(out)
				input := ip033TrafficInput(t, raw)
				input.ServerIP = "127.0.0.1"
				if distinct {
					input.ServerIPs = map[string]string{downloadHost: "127.0.0.1"}
				}
				ip033Exercise(t, bin, input, true, nil, stopServer)
				if mainCalls.Load() == 0 || downloadCalls.Load() == 0 {
					t.Fatalf("both original HTTP hosts/SNI were not observed: main=%d download=%d", mainCalls.Load(), downloadCalls.Load())
				}
				t.Logf("observed original upload and download HTTP hosts/SNI: main_requests=%d download_requests=%d", mainCalls.Load(), downloadCalls.Load())
			})
		}
	}
}

func TestLocalServerIP033Reality(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required")
	}
	certs := ip033Certificates(t)
	handshake := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	handshake.EnableHTTP2 = true
	handshake.TLS = &tls.Config{Certificates: []tls.Certificate{certs.pair}, MinVersion: tls.VersionTLS13}
	handshake.StartTLS()
	defer handshake.Close()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	ip033StartServer(t, bin, "vless", port,
		map[string]any{"decryption": "none", "users": []any{map[string]any{"id": ip033UUID, "flow": "xtls-rprx-vision"}}},
		map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
			"target": handshake.Listener.Addr().String(), "serverNames": []string{ip033Host},
			"privateKey": base64.RawURLEncoding.EncodeToString(private.Bytes()), "shortIds": []string{"aabbccdd"},
		}})
	for _, wrong := range []bool{false, true} {
		t.Run(map[bool]string{false: "correct-key", true: "foreign-key"}[wrong], func(t *testing.T) {
			public := private.PublicKey()
			if wrong {
				public = foreign.PublicKey()
			}
			rows, err := links.Parse("vless://" + ip033UUID + "@" + ip033Host + ":" + strconv.Itoa(port) +
				"?security=reality&type=tcp&fp=chrome&flow=xtls-rprx-vision&sid=aabbccdd&pbk=" + base64.RawURLEncoding.EncodeToString(public.Bytes()))
			if err != nil || len(rows) != 1 || rows[0].Unsupported != "" {
				t.Fatal("own Reality fixture did not parse")
			}
			var out map[string]any
			if err := json.Unmarshal(rows[0].Outbound, &out); err != nil {
				t.Fatal(err)
			}
			// Native JSON may omit SNI and rely on its original dial name.
			delete(object(object(out, "streamSettings"), "realitySettings"), "serverName")
			raw, _ := json.Marshal(out)
			input := ip033TrafficInput(t, raw)
			input.ServerIP = "127.0.0.1"
			ip033Exercise(t, bin, input, !wrong, nil)
		})
	}
}
