package xrayconf

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"luch/internal/model"
	"luch/internal/routing"
)

func ip033Input(t *testing.T, network, security string) Input {
	t.Helper()
	in := testInput()
	in.Server.Address = "upload.example.invalid"
	out := map[string]any{
		"tag": "provider", "protocol": "vless",
		"settings":       map[string]any{"address": in.Server.Address, "port": 443, "id": "11111111-1111-4111-8111-111111111111", "encryption": "none"},
		"streamSettings": map[string]any{"network": network, "security": security, "sockopt": map[string]any{"domainStrategy": "UseIP", "tcpKeepAliveIdle": 45}},
		"mux":            map[string]any{"enabled": false},
	}
	in.Server.Outbound = ip033JSON(t, out)
	return in
}

func ip033JSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ip033Object(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func ip033Build(t *testing.T, in Input) map[string]any {
	t.Helper()
	b, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	return ip033Object(t, b)
}

func ip033Selected(config map[string]any) map[string]any {
	return config["outbounds"].([]any)[0].(map[string]any)
}

func TestServerIP033ImplicitIdentity(t *testing.T) {
	for _, core := range []string{"", model.CoreXray} {
		for _, network := range []string{"tcp", "raw", "ws", "websocket", "grpc", "xhttp", "splithttp", "httpupgrade", "hysteria"} {
			for _, security := range []string{"none", "tls", "reality"} {
				for _, ip := range []string{"192.0.2.7", "2001:db8::7", "::ffff:192.0.2.7"} {
					t.Run(core+"/"+network+"/"+security+"/"+ip, func(t *testing.T) {
						in := ip033Input(t, network, security)
						in.Server.Core = core
						if network == "hysteria" {
							out := ip033Object(t, in.Server.Outbound)
							out["protocol"] = "hysteria"
							out["settings"] = map[string]any{"address": in.Server.Address, "port": 443, "version": 2}
							stream := out["streamSettings"].(map[string]any)
							stream["hysteriaSettings"] = map[string]any{"auth": "fixture", "version": 2}
							stream["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "udphop", "settings": map[string]any{"ports": "443,8443", "interval": 5}}}}
							in.Server.Outbound = ip033JSON(t, out)
						}
						original := append([]byte(nil), in.Server.Outbound...)
						base := ip033Selected(ip033Build(t, in))
						in.ServerIP = ip
						bound := ip033Selected(ip033Build(t, in))
						wantIP := ip
						if strings.HasPrefix(ip, "::ffff:") {
							wantIP = "192.0.2.7"
						}
						if bound["settings"].(map[string]any)["address"] != wantIP {
							t.Fatal("dial address not bound")
						}
						stream := bound["streamSettings"].(map[string]any)
						if security == "tls" || security == "reality" {
							key := security + "Settings"
							if stream[key].(map[string]any)["serverName"] != in.Server.Address {
								t.Fatal("implicit authenticated identity lost")
							}
							delete(stream, key)
						}
						var key, field string
						switch network {
						case "ws", "websocket":
							key, field = "wsSettings", "host"
						case "grpc":
							key, field = "grpcSettings", "authority"
						case "xhttp", "splithttp":
							key, field = "xhttpSettings", "host"
						case "httpupgrade":
							key, field = "httpupgradeSettings", "host"
						}
						if key != "" {
							want := in.Server.Address
							if network == "grpc" && security == "reality" {
								want += ":443"
							}
							if stream[key].(map[string]any)[field] != want {
								t.Fatal("implicit HTTP identity lost")
							}
							delete(stream, key)
						}
						bound["settings"].(map[string]any)["address"] = in.Server.Address
						if !reflect.DeepEqual(base, bound) {
							t.Fatal("unrelated fields changed")
						}
						if !bytes.Equal(original, in.Server.Outbound) {
							t.Fatal("mutated provider input")
						}
					})
				}
			}
		}
	}
}

func TestServerIP033ExplicitIdentityAndTrustUnchanged(t *testing.T) {
	for _, network := range []string{"tcp", "ws", "grpc", "xhttp", "splithttp", "httpupgrade", "hysteria"} {
		for _, security := range []string{"tls", "reality"} {
			t.Run(network+"/"+security, func(t *testing.T) {
				in := ip033Input(t, network, security)
				out := ip033Object(t, in.Server.Outbound)
				stream := out["streamSettings"].(map[string]any)
				stream[security+"Settings"] = map[string]any{
					"serverName": "identity.example.invalid", "fingerprint": "chrome", "alpn": []any{"h2"},
					"certificates":      []any{map[string]any{"usage": "verify", "certificate": []any{"fixture CA"}}},
					"disableSystemRoot": true, "pinnedPeerCertSha256": strings.Repeat("ab", 32),
					"verifyPeerCertByName": "check.example.invalid", "echConfigList": "fixture ECH",
					"publicKey": "fixture public key", "shortId": "abcd", "spiderX": "/fixture",
				}
				key, field := "", "host"
				switch network {
				case "ws":
					key = "wsSettings"
				case "grpc":
					key, field = "grpcSettings", "authority"
				case "xhttp":
					key = "xhttpSettings"
				case "splithttp":
					key = "splithttpSettings"
				case "httpupgrade":
					key = "httpupgradeSettings"
				}
				if key != "" {
					stream[key] = map[string]any{field: "http.example.invalid", "path": "/path", "serviceName": "svc"}
				}
				in.Server.Outbound = ip033JSON(t, out)
				base := ip033Build(t, in)
				in.ServerIP = "2001:db8::7"
				bound := ip033Build(t, in)
				ip033Selected(bound)["settings"].(map[string]any)["address"] = in.Server.Address
				if !reflect.DeepEqual(base, bound) {
					t.Fatal("explicit identity, trust, or unrelated settings changed")
				}
			})
		}
	}
}

func TestServerIP033HTTPDefaultPrecedence(t *testing.T) {
	for _, network := range []string{"ws", "grpc", "xhttp", "httpupgrade"} {
		t.Run(network, func(t *testing.T) {
			in := ip033Input(t, network, "tls")
			out := ip033Object(t, in.Server.Outbound)
			out["streamSettings"].(map[string]any)["tlsSettings"] = map[string]any{"serverName": "tls.example.invalid"}
			in.Server.Outbound = ip033JSON(t, out)
			in.ServerIP = "192.0.2.7"
			stream := ip033Selected(ip033Build(t, in))["streamSettings"].(map[string]any)
			key, field := network+"Settings", "host"
			if network == "httpupgrade" {
				key = "httpupgradeSettings"
			}
			if network == "grpc" {
				field = "authority"
			}
			if stream[key].(map[string]any)[field] != "tls.example.invalid" {
				t.Fatal("TLS name did not supply HTTP identity")
			}
		})
	}
	in := ip033Input(t, "ws", "tls")
	out := ip033Object(t, in.Server.Outbound)
	out["streamSettings"].(map[string]any)["wsSettings"] = map[string]any{"headers": map[string]any{"hOsT": "legacy.example.invalid", "X-Fixture": "keep"}, "path": "/ws"}
	in.Server.Outbound = ip033JSON(t, out)
	in.ServerIP = "192.0.2.7"
	ws := ip033Selected(ip033Build(t, in))["streamSettings"].(map[string]any)["wsSettings"].(map[string]any)
	if _, exists := ws["host"]; exists || ws["headers"].(map[string]any)["hOsT"] != "legacy.example.invalid" {
		t.Fatal("legacy WS Host shadowed")
	}
}

func TestServerIP033DownloadEndpoints(t *testing.T) {
	for _, alias := range []string{"xhttpSettings", "splithttpSettings"} {
		for _, extra := range []bool{false, true} {
			for _, address := range []string{"", "upload.example.invalid", "download.example.invalid", "2001:db8::19"} {
				for _, mapped := range []bool{false, true} {
					t.Run(alias+"/"+address+"/"+map[bool]string{false: "direct", true: "extra"}[extra]+"/"+map[bool]string{false: "unmapped", true: "mapped"}[mapped], func(t *testing.T) {
						in := ip033Input(t, "splithttp", "tls")
						out := ip033Object(t, in.Server.Outbound)
						download := map[string]any{"network": "xhttp", "security": "tls", "port": 8443, "xhttpSettings": map[string]any{"path": "/down", "xmux": map[string]any{"maxConcurrency": 8}}}
						if address != "" {
							download["address"] = address
						}
						download = ip033Object(t, ip033JSON(t, download))
						xhttp := map[string]any{"path": "/up", "mode": "stream-up", "downloadSettings": download}
						if extra {
							xhttp["downloadSettings"] = map[string]any{"address": "shadowed.example.invalid", "network": "xhttp"}
							xhttp["extra"] = map[string]any{"downloadSettings": download, "headers": map[string]any{"X-Keep": "yes"}, "xmux": map[string]any{"maxConnections": 3}}
						}
						out["streamSettings"].(map[string]any)[alias] = xhttp
						in.Server.Outbound = ip033JSON(t, out)
						in.ServerIP = "192.0.2.7"
						if mapped && address != "" {
							in.ServerIPs = map[string]string{address: "192.0.2.7"}
						}
						result := ip033Selected(ip033Build(t, in))["streamSettings"].(map[string]any)[alias].(map[string]any)
						if result["host"] != in.Server.Address {
							t.Fatal("upload HTTP identity lost")
						}
						parent := result
						if extra {
							if result["downloadSettings"].(map[string]any)["address"] != "shadowed.example.invalid" {
								t.Fatal("modified ignored outer download")
							}
							parent = result["extra"].(map[string]any)
							if parent["headers"].(map[string]any)["X-Keep"] != "yes" {
								t.Fatal("extra dropped")
							}
						}
						got := parent["downloadSettings"].(map[string]any)
						rebound := address != "" && (address == in.Server.Address || mapped)
						if rebound {
							identity := address
							if address == "2001:db8::19" {
								identity = "[2001:db8::19]"
							}
							if got["address"] != in.ServerIP || got["tlsSettings"].(map[string]any)["serverName"] != identity || got["xhttpSettings"].(map[string]any)["host"] != identity {
								t.Fatal("download endpoint/identity mismatch")
							}
							got["address"] = address
							delete(got, "tlsSettings")
							delete(got["xhttpSettings"].(map[string]any), "host")
						}
						if !reflect.DeepEqual(got, download) {
							t.Fatal("foreign/no-address download or unrelated fields changed")
						}
					})
				}
			}
		}
	}
}

func TestServerIP033FullChainsAndDialHosts(t *testing.T) {
	in := ip033Input(t, "xhttp", "tls")
	out := ip033Object(t, in.Server.Outbound)
	stream := out["streamSettings"].(map[string]any)
	stream["sockopt"].(map[string]any)["dialerProxy"] = "detour"
	stream["xhttpSettings"] = map[string]any{
		"downloadSettings": map[string]any{"address": "ignored.example.invalid"},
		"extra":            map[string]any{"downloadSettings": map[string]any{"address": "down.example.invalid", "port": 443, "network": "xhttp", "xhttpSettings": map[string]any{"extra": map[string]any{"downloadSettings": map[string]any{"address": "nested.example.invalid", "network": "xhttp", "port": 443}}}}},
		"headers":          map[string]any{"X-Payload": "payload.example.invalid"},
	}
	detour := ip033Object(t, []byte(`{"tag":"detour","protocol":"trojan","settings":{"servers":[{"address":"detour.example.invalid","port":443,"password":"fixture"}]},"streamSettings":{"security":"tls","network":"tcp"},"proxySettings":{"tag":"last"}}`))
	last := ip033Object(t, []byte(`{"tag":"last","protocol":"socks","settings":{"address":"127.0.0.1","port":9000}}`))
	foreign := ip033Object(t, []byte(`{"tag":"foreign","protocol":"trojan","settings":{"address":"foreign.example.invalid","port":443,"password":"fixture"},"streamSettings":{"security":"tls"}}`))
	in.Server.Outbound = ip033JSON(t, out)
	in.Server.FullConfig = ip033JSON(t, map[string]any{"outbounds": []any{out, detour, last, foreign}})
	original := append([]byte(nil), in.Server.FullConfig...)
	if got, want := DialHosts(in.Server), []string{in.Server.Address, "detour.example.invalid", "down.example.invalid", "nested.example.invalid"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("DialHosts: got %v want %v", got, want)
	}
	in.ServerIP = "192.0.2.7"
	in.ServerIPs = map[string]string{"down.example.invalid": "192.0.2.8", "detour.example.invalid": "2001:db8::9", "foreign.example.invalid": "192.0.2.10"}
	got := ip033Build(t, in)["outbounds"].([]any)
	for _, raw := range got {
		item := raw.(map[string]any)
		switch item["tag"] {
		case "detour":
			if item["settings"].(map[string]any)["address"] != "2001:db8::9" || item["proxySettings"].(map[string]any)["tag"] != "last" {
				t.Fatal("detour address/chain lost")
			}
		case "foreign":
			if !reflect.DeepEqual(item, foreign) {
				t.Fatal("unreachable provider peer rewritten")
			}
		}
	}
	if !bytes.Equal(in.Server.FullConfig, original) {
		t.Fatal("provider full config mutated")
	}
}

func TestServerIP033NoBindingBridgeAndValidation(t *testing.T) {
	in := ip033Input(t, "ws", "tls")
	base, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	in.ServerIPs = map[string]string{}
	empty, err := Build(in)
	if err != nil || !bytes.Equal(base, empty) {
		t.Fatal("omitted/empty binding changed bytes")
	}
	in.ServerIPs = map[string]string{"unrelated.example.invalid": "192.0.2.8"}
	unrelated, err := Build(in)
	if err != nil || !bytes.Equal(base, unrelated) {
		t.Fatal("unused mapping changed bytes")
	}
	for _, mode := range []string{"proxy", "tun"} {
		for _, value := range []string{"secret.invalid", "192.0.2.7:443", "[2001:db8::7]", "fe80::7%secret", " 192.0.2.7", "192.0.2.7/32"} {
			in := ip033Input(t, "tcp", "tls")
			in.Settings.Mode = mode
			in.ServerIP = value
			if _, err := Build(in); !errors.Is(err, ErrInvalidServerIP) || strings.Contains(err.Error(), value) {
				t.Fatal("primary IP must produce named value-free error")
			}
			in.ServerIP = ""
			in.ServerIPs = map[string]string{in.Server.Address: value}
			if _, err := Build(in); !errors.Is(err, ErrInvalidServerIPs) || strings.Contains(err.Error(), value) {
				t.Fatal("mapped IP must produce named value-free error")
			}
		}
	}
	in = ip033Input(t, "ws", "tls")
	in.ServerIP = "192.0.2.7"
	in.ServerIPs = map[string]string{in.Server.Address: "192.0.2.8"}
	if _, err := Build(in); !errors.Is(err, ErrConflictingServerIP) {
		t.Fatal("conflicting primary accepted")
	}
	in.Server.Core = model.CoreSingbox
	in.Server.Outbound = json.RawMessage(`{"protocol":"socks","settings":{"address":"127.0.0.1","port":9000,"user":"fixture","pass":"fixture"}}`)
	in.ServerIP, in.ServerIPs = "", nil
	base, err = Build(in)
	if err != nil {
		t.Fatal(err)
	}
	in.ServerIP = "192.0.2.7"
	in.ServerIPs = map[string]string{"127.0.0.1": "192.0.2.8"}
	bridge, err := Build(in)
	if err != nil || !bytes.Equal(base, bridge) || len(DialHosts(in.Server)) != 0 {
		t.Fatal("non-Xray bridge changed")
	}
}

func TestServerIP033TunExceptions(t *testing.T) {
	for _, core := range []string{"", model.CoreXray} {
		t.Run("domain/"+core, func(t *testing.T) {
			in := ip033Input(t, "xhttp", "tls")
			in.Server.Core = core
			in.Settings.Mode = "tun"
			in.ServerIP = "192.0.2.7"
			in.ServerIPs = map[string]string{in.Server.Address: in.ServerIP, "down.example.invalid": "2001:db8::9"}
			out := ip033Object(t, in.Server.Outbound)
			out["streamSettings"].(map[string]any)["xhttpSettings"] = map[string]any{"downloadSettings": map[string]any{"address": "down.example.invalid", "network": "xhttp", "port": 8443}}
			in.Server.Outbound = ip033JSON(t, out)
			rules := ip033Build(t, in)["routing"].(map[string]any)["rules"].([]any)
			if rules[0].(map[string]any)["domain"].([]any)[0] != "full:"+in.Server.Address ||
				rules[0].(map[string]any)["outboundTag"] != routing.DirectTag ||
				rules[1].(map[string]any)["outboundTag"] != "luch-dns-out" {
				t.Fatal("original domain exception or DNS priority lost")
			}
			for _, raw := range rules {
				rule := raw.(map[string]any)
				ips, _ := rule["ip"].([]any)
				for _, ip := range ips {
					if ip == in.ServerIP || ip == "2001:db8::9" {
						t.Fatal("resolved domain endpoint must not bypass unrelated site policy")
					}
				}
			}
		})
	}
	for _, core := range []string{"", model.CoreXray, model.CoreSingbox} {
		t.Run("literal/"+core, func(t *testing.T) {
			in := ip033Input(t, "tcp", "none")
			in.Server.Core = core
			in.Server.Address = "192.0.2.19"
			in.Settings.Mode = "tun"
			in.ServerIP = "192.0.2.7"
			rules := ip033Build(t, in)["routing"].(map[string]any)["rules"].([]any)
			if rules[0].(map[string]any)["ip"].([]any)[0] != in.Server.Address ||
				rules[1].(map[string]any)["ip"].([]any)[0] != in.ServerIP ||
				rules[2].(map[string]any)["outboundTag"] != "luch-dns-out" {
				t.Fatal("literal endpoint legacy exceptions changed")
			}
		})
	}
	t.Run("singbox-domain", func(t *testing.T) {
		in := ip033Input(t, "tcp", "none")
		in.Server.Core = model.CoreSingbox
		in.Settings.Mode = "tun"
		in.ServerIP = "192.0.2.7"
		rules := ip033Build(t, in)["routing"].(map[string]any)["rules"].([]any)
		if rules[0].(map[string]any)["domain"].([]any)[0] != "full:"+in.Server.Address ||
			rules[1].(map[string]any)["ip"].([]any)[0] != in.ServerIP ||
			rules[2].(map[string]any)["outboundTag"] != "luch-dns-out" {
			t.Fatal("sing-box legacy endpoint exceptions changed")
		}
	})
}

func TestServerIP033OriginalIPDefaults(t *testing.T) {
	for _, original := range []struct{ address, identity, authority string }{
		{"192.0.2.19", "192.0.2.19", "192.0.2.19:443"},
		{"2001:0db8:0:0:0:0:0:19", "[2001:db8::19]", "[2001:db8::19]:443"},
		{"[2001:db8::19]", "[2001:db8::19]", "[2001:db8::19]:443"},
		{"::ffff:192.0.2.19", "192.0.2.19", "192.0.2.19:443"},
	} {
		for _, network := range []string{"tcp", "ws", "grpc", "xhttp", "httpupgrade"} {
			for _, security := range []string{"none", "tls", "reality"} {
				t.Run(original.address+"/"+network+"/"+security, func(t *testing.T) {
					in := ip033Input(t, network, security)
					out := ip033Object(t, in.Server.Outbound)
					out["settings"].(map[string]any)["address"] = original.address
					in.Server.Outbound = ip033JSON(t, out)
					if len(DialHosts(in.Server)) != 0 {
						t.Fatal("literal IP returned as dial hostname")
					}
					in.ServerIP = "2001:db8::7"
					stream := ip033Selected(ip033Build(t, in))["streamSettings"].(map[string]any)
					if security != "none" && stream[security+"Settings"].(map[string]any)["serverName"] != original.identity {
						t.Fatal("original IP TLS identity not canonicalized like core")
					}
					key, field := network+"Settings", "host"
					if network == "httpupgrade" {
						key = "httpupgradeSettings"
					}
					want := original.identity
					if network == "grpc" {
						field, want = "authority", original.authority
					}
					if network != "tcp" && stream[key].(map[string]any)[field] != want {
						t.Fatal("original IP HTTP identity/default port lost")
					}
				})
			}
		}
	}
}

func TestServerIP033LegacyAndFullOnly(t *testing.T) {
	for _, fixture := range []struct{ protocol, settings string }{
		{"vless", `{"vnext":[{"address":"upload.example.invalid","port":443,"users":[{"id":"fixture","encryption":"none","flow":"xtls-rprx-vision"}],"fixture":"kept"}],"fragment":"keep"}`},
		{"vmess", `{"vnext":[{"address":"upload.example.invalid","port":443,"users":[{"id":"fixture","security":"auto","alterId":0}],"fixture":"kept"}]}`},
		{"trojan", `{"servers":[{"address":"upload.example.invalid","port":443,"password":"fixture","fixture":"kept"}]}`},
		{"shadowsocks", `{"servers":[{"address":"upload.example.invalid","port":443,"password":"fixture","method":"aes-128-gcm","fixture":"kept"}]}`},
		{"socks", `{"servers":[{"address":"upload.example.invalid","port":443,"users":[{"user":"fixture","pass":"fixture"}],"fixture":"kept"}]}`},
		{"http", `{"servers":[{"address":"upload.example.invalid","port":443,"users":[{"user":"fixture","pass":"fixture"}],"fixture":"kept"}]}`},
	} {
		for _, fullOnly := range []bool{false, true} {
			t.Run(fixture.protocol+"/"+map[bool]string{false: "outbound", true: "full-only"}[fullOnly], func(t *testing.T) {
				in := ip033Input(t, "tcp", "tls")
				out := ip033Object(t, in.Server.Outbound)
				out["protocol"] = fixture.protocol
				out["settings"] = ip033Object(t, []byte(fixture.settings))
				if fullOnly {
					in.Server.Outbound = nil
					in.Server.FullConfig = ip033JSON(t, map[string]any{"outbounds": []any{out}})
				} else {
					in.Server.Outbound = ip033JSON(t, out)
				}
				if got := DialHosts(in.Server); !reflect.DeepEqual(got, []string{in.Server.Address}) {
					t.Fatal("legacy/full-only dial hostname lost")
				}
				base := ip033Build(t, in)
				in.ServerIP = "192.0.2.7"
				bound := ip033Build(t, in)
				selected := ip033Selected(bound)
				selected["settings"].(map[string]any)["address"] = in.Server.Address
				stream := selected["streamSettings"].(map[string]any)
				if stream["tlsSettings"].(map[string]any)["serverName"] != in.Server.Address {
					t.Fatal("legacy identity lost")
				}
				delete(stream, "tlsSettings")
				if !reflect.DeepEqual(base, bound) {
					t.Fatal("legacy credentials/chain/unrelated fields changed")
				}
			})
		}
	}
}

func TestServerIP033EffectiveSettingsOnly(t *testing.T) {
	in := ip033Input(t, "tcp", "tls")
	out := ip033Object(t, in.Server.Outbound)
	stream := out["streamSettings"].(map[string]any)
	stream["method"] = "xhttp"
	stream["realitySettings"] = map[string]any{"serverName": "inactive.example.invalid"}
	stream["splithttpSettings"] = map[string]any{"downloadSettings": map[string]any{"address": "ignored-alias.example.invalid", "network": "xhttp"}}
	stream["xhttpSettings"] = map[string]any{
		"host": "explicit.example.invalid", "path": "/up", "mode": "stream-up",
		"downloadSettings": map[string]any{"address": "ignored-outer.example.invalid", "network": "xhttp"},
		"extra": map[string]any{
			"host":             "ignored-extra-host.example.invalid",
			"downloadSettings": map[string]any{"address": "down.example.invalid", "network": "xhttp", "security": "tls", "port": 8443, "tlsSettings": map[string]any{"serverName": "down-identity.example.invalid", "verifyPeerCertByName": "verify.example.invalid", "pinnedPeerCertSha256": strings.Repeat("ab", 32), "echConfigList": "fixture"}, "xhttpSettings": map[string]any{"host": "down-http.example.invalid"}},
		},
	}
	in.Server.Outbound = ip033JSON(t, out)
	wantHosts := []string{in.Server.Address, "down.example.invalid"}
	if !reflect.DeepEqual(DialHosts(in.Server), wantHosts) {
		t.Fatal("method precedence or alias/extra shadowing lost")
	}
	base := ip033Build(t, in)
	in.ServerIPs = map[string]string{in.Server.Address: "192.0.2.7", "down.example.invalid": "2001:db8::8", "ignored-alias.example.invalid": "192.0.2.9", "ignored-outer.example.invalid": "192.0.2.10"}
	bound := ip033Build(t, in)
	selected := ip033Selected(bound)
	if selected["settings"].(map[string]any)["address"] != "192.0.2.7" {
		t.Fatal("map-only primary binding lost")
	}
	selected["settings"].(map[string]any)["address"] = in.Server.Address
	stream = selected["streamSettings"].(map[string]any)
	delete(stream, "tlsSettings")
	download := stream["xhttpSettings"].(map[string]any)["extra"].(map[string]any)["downloadSettings"].(map[string]any)
	if download["address"] != "2001:db8::8" {
		t.Fatal("effective extra download not bound")
	}
	download["address"] = "down.example.invalid"
	if !reflect.DeepEqual(base, bound) {
		t.Fatal("shadowed settings or explicit download trust/identity changed")
	}
	for _, extra := range []any{nil, map[string]any{"xmux": map[string]any{"maxConnections": 3}}} {
		stream = out["streamSettings"].(map[string]any)
		stream["xhttpSettings"].(map[string]any)["extra"] = extra
		in.Server.Outbound = ip033JSON(t, out)
		if !reflect.DeepEqual(DialHosts(in.Server), []string{in.Server.Address}) {
			t.Fatal("null/absent-extra download must not inherit outer settings")
		}
	}
}

func TestServerIP033DialHostsDeduplicatesAndRejectsBrokenChains(t *testing.T) {
	in := ip033Input(t, "xhttp", "tls")
	out := ip033Object(t, in.Server.Outbound)
	out["streamSettings"].(map[string]any)["xhttpSettings"] = map[string]any{"downloadSettings": map[string]any{"address": in.Server.Address, "network": "xhttp", "port": 443}}
	in.Server.Outbound = ip033JSON(t, out)
	if !reflect.DeepEqual(DialHosts(in.Server), []string{in.Server.Address}) {
		t.Fatal("duplicate dial hosts")
	}
	download := out["streamSettings"].(map[string]any)["xhttpSettings"].(map[string]any)["downloadSettings"].(map[string]any)
	download["address"] = strings.ToUpper(in.Server.Address) + "."
	in.Server.Outbound = ip033JSON(t, out)
	if !reflect.DeepEqual(DialHosts(in.Server), []string{in.Server.Address}) {
		t.Fatal("DNS-equivalent duplicate dial hosts")
	}
	in.ServerIP = "192.0.2.7"
	stream := ip033Selected(ip033Build(t, in))["streamSettings"].(map[string]any)
	bound := stream["xhttpSettings"].(map[string]any)["downloadSettings"].(map[string]any)
	if bound["address"] != in.ServerIP || bound["xhttpSettings"].(map[string]any)["host"] != download["address"] {
		t.Fatal("DNS-equivalent endpoint must bind while preserving original identity spelling")
	}
	in.ServerIP = ""
	out["proxySettings"] = map[string]any{"tag": "missing"}
	in.Server.Outbound = ip033JSON(t, out)
	if len(DialHosts(in.Server)) != 0 {
		t.Fatal("invalid chain should defer validation to Build")
	}
	for _, key := range []string{"", " ", " upload.example.invalid"} {
		in := ip033Input(t, "tcp", "none")
		in.ServerIPs = map[string]string{key: "192.0.2.7"}
		if _, err := Build(in); !errors.Is(err, ErrInvalidServerIPs) {
			t.Fatal("invalid exact-map name accepted")
		}
	}
	in = ip033Input(t, "tcp", "none")
	in.ServerIPs = map[string]string{in.Server.Address: "192.0.2.7", strings.ToUpper(in.Server.Address) + ".": "192.0.2.8"}
	if _, err := Build(in); !errors.Is(err, ErrInvalidServerIPs) {
		t.Fatal("conflicting DNS-equivalent map entries accepted")
	}
	in = ip033Input(t, "tcp", "none")
	in.ServerIPs = map[string]string{strings.ToUpper(in.Server.Address) + ".": "192.0.2.7"}
	if ip033Selected(ip033Build(t, in))["settings"].(map[string]any)["address"] != "192.0.2.7" {
		t.Fatal("ASCII DNS-equivalent map key not matched")
	}
	in.ServerIPs = map[string]string{"sub." + in.Server.Address: "192.0.2.7"}
	if ip033Selected(ip033Build(t, in))["settings"].(map[string]any)["address"] != in.Server.Address {
		t.Fatal("map must not use suffix/subdomain matching")
	}
}

func TestServerIP033BridgeLegacyValidationUnchanged(t *testing.T) {
	in := ip033Input(t, "tcp", "none")
	in.Server.Core = model.CoreSingbox
	in.Server.Outbound = json.RawMessage(`{"protocol":"socks","settings":{"address":"127.0.0.1","port":9000}}`)
	base, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	in.ServerIP = "secret.invalid"
	in.ServerIPs = map[string]string{"secret.invalid": "invalid"}
	got, err := Build(in)
	if err != nil || !bytes.Equal(base, got) {
		t.Fatal("second-core proxy gained validation/rewrites")
	}
	in.Settings.Mode = "tun"
	if _, err := Build(in); err == nil || strings.Contains(err.Error(), "secret.invalid") {
		t.Fatal("existing second-core TUN validation lost")
	}
}
