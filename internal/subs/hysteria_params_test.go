package subs

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"luch/internal/model"
)

func TestHysteriaParameterSubscriptionMatrix(t *testing.T) {
	type testCase struct {
		name, query, rejectedKey, noteKey string
	}
	var cases []testCase
	for _, key := range []string{"ech", "flow", "host", "type", "encryption", "mode", "vcn", "certFuture", "pinFuture", "tlsFuture", "disable_sni", "enable_tls"} {
		cases = append(cases, testCase{name: "empty-" + key, query: key + "="})
	}
	for _, value := range []string{"hysteria", "hysteria2", "udp", "tcp", "raw"} {
		cases = append(cases, testCase{name: "type-" + value, query: "type=" + value})
	}
	for _, query := range []string{"encryption=none", "obfs=none", "udp=1", "udp=true", "fastopen=0", "fastopen=1"} {
		cases = append(cases, testCase{name: query, query: query})
	}
	for _, pair := range [][2]string{
		{"keepalive", "30"}, {"keepalive", "10s"}, {"congestion_control", "bbr"},
		{"connectionReceiveWindow", "1048576"}, {"streamReceiveWindow", "1048576"},
		{"recv_window", "1048576"}, {"recv_window_conn", "1048576"},
		{"idle", "30"}, {"idle_timeout", "30s"}, {"max_idle_timeout", "30s"},
		{"hopInterval", "30"}, {"hop-interval", "30s"},
	} {
		cases = append(cases, testCase{name: pair[0] + "-" + pair[1], query: pair[0] + "=" + url.QueryEscape(pair[1]), noteKey: pair[0]})
	}
	for _, pair := range [][2]string{
		{"ech", "security-value"}, {"vcn", "security-value/"},
		{"disable_sni", "true"}, {"enable_tls", "false"},
		{"obfs", "unknown-mask"}, {"udp", "0"}, {"udp", "false"},
		{"fragment", "1"}, {"type", "ws"}, {"type", "grpc"},
		{"encryption", "aes-128-gcm"},
		{"certFuture", "security-value"}, {"pinFuture", "security-value"},
		{"verifyFuture", "security-value"}, {"tlsFuture", "security-value"},
		{"pcs", "not-a-certificate-hash"},
	} {
		cases = append(cases, testCase{name: "reject-" + pair[0] + "-" + pair[1], query: pair[0] + "=" + url.QueryEscape(pair[1]), rejectedKey: pair[0]})
	}
	for _, scheme := range []string{"hysteria", "hysteria2"} {
		t.Run(scheme, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					body := scheme + "://fixture-password@example.test:443?sni=example.test&" + tc.query
					server := testServer(t, func(w http.ResponseWriter, r *http.Request) {
						fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(body)))
					})
					_, rows, _, err := Fetch(context.Background(), model.Subscription{ID: "same-subscription", URL: server.URL}, "")
					if err != nil || len(rows) != 1 {
						t.Fatalf("refresh discarded row: rows=%d error=%v", len(rows), err)
					}
					row := rows[0]
					if tc.rejectedKey == "" {
						if row.Unsupported != "" {
							t.Fatalf("harmless parameter rejected: %s", row.Unsupported)
						}
						if tc.noteKey != "" && !strings.Contains(strings.Join(row.Notes, "\n"), tc.noteKey) {
							t.Fatalf("ignored performance parameter lacks named note: %s", tc.noteKey)
						}
						if row.Security == "tls-insecure" {
							t.Fatal("neutral/empty parameter disabled TLS verification")
						}
					} else {
						if row.Unsupported == "" || !strings.Contains(row.Unsupported, tc.rejectedKey) {
							t.Fatalf("unsafe parameter lacks named rejection: %q", row.Unsupported)
						}
						summary := Summary(rows)
						if !strings.Contains(summary, "[параметр "+tc.rejectedKey+"]") {
							t.Fatalf("refresh log lost rejected parameter name: %s", summary)
						}
						if strings.Contains(summary, "security-value") || strings.Contains(summary, "fixture-password") || strings.Contains(summary, "example.test") {
							t.Fatal("refresh log exposed provider data")
						}
					}
				})
			}
		})
	}
}

func TestHysteriaPCSPinSubscriptionMatrix(t *testing.T) {
	pin := strings.Repeat("a", 64)
	foreign := strings.Repeat("b", 64)
	for _, scheme := range []string{"hysteria", "hysteria2"} {
		for _, tc := range []struct {
			name, tail string
			supported  bool
		}{
			{"pcs", "pcs=" + pin, true},
			{"insecure-pcs", "insecure=1&pcs=" + pin, true},
			{"same-aliases", "insecure=1&pcs=" + pin + "&pinSHA256=" + strings.ToUpper(pin), true},
			{"conflicting-aliases", "insecure=1&pcs=" + pin + "&pinSHA256=" + foreign, false},
			{"malformed", "insecure=1&pcs=not-a-certificate-hash", false},
		} {
			t.Run(scheme+"/"+tc.name, func(t *testing.T) {
				body := scheme + "://fixture-password@example.test:443?sni=example.test&" + tc.tail
				server := testServer(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) })
				_, rows, _, err := Fetch(context.Background(), model.Subscription{ID: "same", URL: server.URL}, "")
				if err != nil || len(rows) != 1 {
					t.Fatalf("row disappeared: %v", err)
				}
				row := rows[0]
				// Neither production core supports the full-leaf pin on HY1.
				wantSupported := tc.supported && scheme == "hysteria2"
				if !wantSupported {
					if row.Unsupported == "" || !strings.Contains(row.Unsupported, "pcs") {
						t.Fatalf("lost pcs constraint or its rejection name: %q", row.Unsupported)
					}
					return
				}
				if row.Unsupported != "" || row.Core != model.CoreXray || row.Security != "tls-pin" {
					t.Fatalf("pcs did not select leaf-pinned Xray: core=%s security=%s reason=%s", row.Core, row.Security, row.Unsupported)
				}
				if strings.Contains(string(row.Outbound), "allowInsecure") || !strings.Contains(string(row.Outbound), "pinnedPeerCertSha256") {
					t.Fatal("insecure bypassed pcs, or pcs was dropped")
				}
			})
		}
	}
}
