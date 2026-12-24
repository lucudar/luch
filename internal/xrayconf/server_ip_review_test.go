package xrayconf

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"luch/internal/routing"
)

// cb0b20e transport/internet/splithttp/dialer.go replaces the download
// SocketSettings wholesale when the effective upload sockopt has penetrate.
func TestServerIPReviewEffectiveDownloadSockopt(t *testing.T) {
	for _, extra := range []bool{false, true} {
		for _, penetrate := range []bool{false, true} {
			for _, inheritedTag := range []string{"", "inherited"} {
				name := map[bool]string{false: "outer", true: "extra"}[extra] + "/" +
					map[bool]string{false: "local", true: "penetrate"}[penetrate] + "/" + inheritedTag
				t.Run(name, func(t *testing.T) {
					in := ip033Input(t, "xhttp", "tls")
					in.Server.Address = "upload.example.test"
					in.Settings.Mode = "tun"
					out := ip033Object(t, in.Server.Outbound)
					mapAt(out, "settings")["address"] = in.Server.Address
					s := mapAt(out, "streamSettings")
					s["sockopt"] = map[string]any{"penetrate": penetrate, "dialerProxy": inheritedTag}
					download := map[string]any{
						"address": "download.example.test", "port": 443, "network": "xhttp",
						"sockopt": map[string]any{"dialerProxy": "local"},
						"xhttpSettings": map[string]any{"downloadSettings": map[string]any{
							"address": "nested.example.test", "port": 443, "network": "xhttp",
							"sockopt": map[string]any{"dialerProxy": "nested-local"},
						}},
					}
					xhttp := map[string]any{"downloadSettings": download}
					if extra {
						xhttp = map[string]any{"extra": xhttp}
					}
					s["xhttpSettings"] = xhttp
					all := []any{out}
					for _, tag := range []string{"inherited", "local", "nested-local"} {
						all = append(all, map[string]any{
							"tag": tag, "protocol": "trojan",
							"settings":       map[string]any{"address": tag + ".example.test", "port": 443, "password": "fixture"},
							"streamSettings": map[string]any{"network": "tcp", "security": "tls"},
						})
					}
					in.Server.Outbound = ip033JSON(t, out)
					in.Server.FullConfig = ip033JSON(t, map[string]any{"outbounds": all})
					original := append([]byte(nil), in.Server.FullConfig...)
					reachable := map[string]bool{"upload.example.test": true, "download.example.test": true, "nested.example.test": true}
					if inheritedTag != "" {
						reachable["inherited.example.test"] = true
					}
					if !penetrate {
						reachable["local.example.test"] = true
						reachable["nested-local.example.test"] = true
					}
					gotHosts := map[string]bool{}
					for _, host := range DialHosts(in.Server) {
						gotHosts[host] = true
					}
					if !reflect.DeepEqual(gotHosts, reachable) {
						t.Errorf("DialHosts got %v want %v", gotHosts, reachable)
					}
					in.ServerIPs = map[string]string{
						"upload.example.test": "192.0.2.1", "download.example.test": "192.0.2.2", "nested.example.test": "192.0.2.3",
						"inherited.example.test": "192.0.2.4", "local.example.test": "192.0.2.5", "nested-local.example.test": "192.0.2.6",
					}
					config := ip033Build(t, in)
					bound := config["outbounds"].([]any)
					for _, raw := range bound {
						item := raw.(map[string]any)
						tag := stringAt(item, "tag")
						if tag != "inherited" && tag != "local" && tag != "nested-local" {
							continue
						}
						host := tag + ".example.test"
						want := host
						if reachable[host] {
							want = in.ServerIPs[host]
						}
						if stringAt(mapAt(item, "settings"), "address") != want {
							t.Errorf("detour %s mutation does not match effective reachability", tag)
						}
					}
					boundDownload := downloadStream(mapAt(ip033Selected(config), "streamSettings"))
					if boundDownload["address"] != "192.0.2.2" || downloadStream(boundDownload)["address"] != "192.0.2.3" {
						t.Error("reachable download endpoints were not bound")
					}
					if !reflect.DeepEqual(mapAt(boundDownload, "sockopt"), mapAt(download, "sockopt")) {
						t.Error("provider download socket configuration mutated")
					}
					exceptions := map[string]bool{}
					for _, raw := range mapAt(config, "routing")["rules"].([]any) {
						rule := raw.(map[string]any)
						if rule["outboundTag"] != routing.DirectTag {
							continue
						}
						ips, _ := rule["ip"].([]any)
						for _, ip := range ips {
							exceptions[ip.(string)] = true
						}
					}
					for host, ip := range in.ServerIPs {
						// Route policy may omit reachable IP exceptions, but an
						// unreachable shadowed detour must never acquire one.
						if !reachable[host] && exceptions[ip] {
							t.Errorf("unreachable %s acquired a TUN direct exception", host)
						}
					}
					if !bytes.Equal(original, in.Server.FullConfig) {
						t.Error("provider input mutated")
					}
				})
			}
		}
	}
}

// Decode the generated JSON exactly like Xray's tagged TLSConfig and
// REALITYConfig structs, rather than asserting only map spellings.
func TestServerIPReviewServerNameCase(t *testing.T) {
	for _, security := range []string{"tls", "reality"} {
		for _, network := range []string{"tcp", "ws", "grpc", "xhttp"} {
			for _, fields := range []map[string]any{
				{"ServerName": "explicit.example.test"},
				{"SERVERNAME": "explicit.example.test"},
				{"servername": "explicit.example.test"},
				{"serverName": "earlier.example.test", "servername": "explicit.example.test"},
				{"serverName": "explicit.example.test", "servername": nil},
				{"ServerName": ""},
				{"servername": ""},
				{"servername": nil},
			} {
				raw := string(ip033JSON(t, fields))
				t.Run(security+"/"+network+"/"+raw, func(t *testing.T) {
					in := ip033Input(t, network, security)
					in.Server.Address = "upload.example.test"
					out := ip033Object(t, in.Server.Outbound)
					mapAt(out, "settings")["address"] = in.Server.Address
					s := mapAt(out, "streamSettings")
					fields["pinnedPeerCertSha256"] = strings.Repeat("ab", 32)
					fields["verifyPeerCertByName"] = "verified.example.test"
					fields["echConfigList"] = "fixture-ech"
					s[security+"Settings"] = fields
					in.Server.Outbound = ip033JSON(t, out)
					original := append([]byte(nil), in.Server.Outbound...)
					var before struct {
						ServerName string `json:"serverName"`
					}
					if err := json.Unmarshal(ip033JSON(t, fields), &before); err != nil {
						t.Fatal(err)
					}
					in.ServerIP = "192.0.2.7"
					boundStream := mapAt(ip033Selected(ip033Build(t, in)), "streamSettings")
					boundTLS := mapAt(boundStream, security+"Settings")
					var after struct {
						ServerName string `json:"serverName"`
					}
					if err := json.Unmarshal(ip033JSON(t, boundTLS), &after); err != nil {
						t.Fatal(err)
					}
					want := before.ServerName
					if want == "" {
						want = in.Server.Address
					}
					if after.ServerName != want {
						t.Errorf("native decoded identity got %q want %q", after.ServerName, want)
					}
					if before.ServerName != "" && !reflect.DeepEqual(fields, boundTLS) {
						t.Error("explicit identity or trust map changed")
					}
					for _, key := range []string{"pinnedPeerCertSha256", "verifyPeerCertByName", "echConfigList"} {
						if boundTLS[key] != fields[key] {
							t.Errorf("explicit %s changed", key)
						}
					}
					if security == "tls" && network != "tcp" {
						field := "host"
						if network == "grpc" {
							field = "authority"
						}
						if mapAt(boundStream, network+"Settings")[field] != want {
							t.Error("HTTP default did not use effective explicit TLS name")
						}
					}
					if !bytes.Equal(original, in.Server.Outbound) {
						t.Error("provider input mutated")
					}
				})
			}
		}
	}
}

func TestServerIPReviewInvalidServerNameNotRepaired(t *testing.T) {
	for _, security := range []string{"tls", "reality"} {
		for _, invalid := range []any{123, true, []any{"invalid"}, map[string]any{"invalid": true}} {
			in := ip033Input(t, "tcp", security)
			out := ip033Object(t, in.Server.Outbound)
			explicit := map[string]any{"ServerName": invalid, "servername": "explicit.example.test"}
			mapAt(out, "streamSettings")[security+"Settings"] = explicit
			in.Server.Outbound = ip033JSON(t, out)
			in.ServerIP = "192.0.2.7"
			actual := mapAt(mapAt(ip033Selected(ip033Build(t, in)), "streamSettings"), security+"Settings")
			if !reflect.DeepEqual(actual, ip033Object(t, ip033JSON(t, explicit))) {
				t.Fatal("invalid explicit identity was silently repaired")
			}
		}
	}
}
