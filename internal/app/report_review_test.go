package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"luch/internal/core"
	"luch/internal/model"
)

func TestReportReviewNames(t *testing.T) {
	r := NewRedactor([]byte("generated-fixture-key"))
	servers := []model.Server{
		{Name: "DE", Address: "one.report.example"},
		{Name: "1", Address: "two.report.example"},
		{Name: "🇩🇪 Быстрый 🚀", Address: "three.report.example"},
		{Name: "🌟", Address: "four.report.example"},
		{Name: "Provider five.report.example", Address: "five.report.example"},
		{Name: "six.report.example", Address: "six.report.example"},
	}
	r.SetKnown(servers, []model.Subscription{{Name: "Fixture Subscription", URL: "https://sub.report.example/key"}},
		[]model.RoutingProfile{{Name: "Fixture Profile", SourceURL: "https://profile.report.example/key"}})
	raw := "DEBUG CODE DE: DE; DE. 1; 1. 10 21 v1 1.0 12:1:00\n"
	for _, srv := range servers[2:] {
		raw += "сервер " + srv.Name + ": frozen\n"
	}
	raw += "Fixture Subscription / Fixture Profile"
	// Ordinary logs have already hidden domains by the time a report sees them.
	clean, err := r.safeReport(r.Redact(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"DEBUG CODE", "10 21 v1 1.0 12:1:00"} {
		if !strings.Contains(clean, keep) {
			t.Fatalf("corrupted %q: %s", keep, clean)
		}
	}
	for _, srv := range servers {
		if !strings.Contains(clean, r.reportServerLabel(srv.Address)) {
			t.Fatalf("missing label for fixture %q: %s", srv.Name, clean)
		}
		if r.checkReport("сервер "+srv.Name+": ошибка") == nil {
			t.Fatalf("self-check accepted name %q", srv.Name)
		}
	}
	for _, bad := range []string{"Быстрый", "🌟", "Provider", "Fixture Subscription", "Fixture Profile"} {
		if strings.Contains(clean, bad) {
			t.Fatalf("name leaked: %q: %s", bad, clean)
		}
	}
	for _, name := range []string{"Fixture Subscription", "Fixture Profile"} {
		if r.checkReport(name) == nil {
			t.Fatalf("self-check accepted %q", name)
		}
	}
	// Names removed by refresh remain sensitive for old journal entries.
	r.SetKnown(nil, nil, nil)
	if clean2, err := r.safeReport(raw); err != nil || clean2 != clean {
		t.Fatalf("history changed: %s %v", clean2, err)
	}
}

func TestReportReviewEqualLengthConfigChanges(t *testing.T) {
	r := NewRedactor([]byte("generated-fixture-key"))
	config := func(suffix string) json.RawMessage {
		return json.RawMessage(`{"settings":{"vnext":[{"address":"addr-` + suffix + `.report.example"}]},"streamSettings":{"tlsSettings":{"serverName":"sni-` + suffix + `.report.example"},"wsSettings":{"headers":{"Host":"ws-` + suffix + `.report.example:443"}},"xhttpSettings":{"host":"xh-` + suffix + `.report.example","extra":{"downloadSettings":{"address":"down-` + suffix + `.report.example","host":"single-` + suffix + `"}}}}}`)
	}
	for _, version := range []string{"old", "new"} {
		r.SetKnown([]model.Server{{ID: "same", Address: "same.report.example", Outbound: config(version),
			FullConfig: json.RawMessage(`{"outbounds":[{"server":"full-` + version + `.report.example"}]}`),
			SingBox:    json.RawMessage(`{"server":"sb-` + version + `.report.example","tls":{"server_name":"tls-` + version + `.report.example"}}`)}}, nil, nil)
	}
	var hosts []string
	for _, v := range []string{"old", "new"} {
		for _, prefix := range []string{"addr-", "sni-", "ws-", "xh-", "down-", "full-", "sb-", "tls-"} {
			hosts = append(hosts, prefix+v+".report.example")
		}
		hosts = append(hosts, "single-"+v)
	}
	for _, host := range hosts {
		if r.checkReport(host) == nil {
			t.Errorf("self-check accepted %s", host)
		}
		clean, err := r.safeReport("dial " + host + ":443")
		if err != nil || strings.Contains(clean, host) {
			t.Errorf("leaked %s: %s %v", host, clean, err)
		}
		clean, err = r.safeReport("lookup " + host + ". failed")
		if err != nil || strings.Contains(clean, host) {
			t.Errorf("trailing-dot host leaked %s: %s %v", host, clean, err)
		}
		if r.checkReport("lookup "+host+". failed") == nil {
			t.Errorf("self-check accepted trailing-dot host %s", host)
		}
	}
	if strings.Contains(r.Redact("sni-new.report.example"), "sni-new") {
		t.Fatal("same-length config update ignored")
	}
}

func TestReportReviewPublicNetworkIPs(t *testing.T) {
	r := NewRedactor([]byte("generated-fixture-key"))
	public := []string{"1.1.1.1", "8.8.8.8", "203.0.113.4", "2001:db8::4",
		"2606:4700:4700::1111", "2001:4860:4860::8888", "::ffff:8.8.8.8"}
	private := []string{"10.1.2.3", "192.168.1.2", "172.19.0.1", "127.0.0.1",
		"169.254.1.2", "100.64.0.1", "100.127.255.254", "::1", "fe80::1%eth0", "fdfe:dcba:9876::1"}
	raw := "DNS: " + strings.Join(public, ", ") + "\nLAN/TUN: " + strings.Join(private, ", ")
	clean, err := r.safeReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range public {
		if strings.Contains(clean, ip) || r.checkReport("DNS ["+ip+"]:53") == nil {
			t.Errorf("public IP leaked/accepted: %s: %s", ip, clean)
		}
	}
	for _, ip := range private {
		if !strings.Contains(clean, ip) {
			t.Errorf("local IP lost: %s: %s", ip, clean)
		}
	}
	a, _ := r.safeReport("DNS 8.8.8.8")
	b, _ := r.safeReport("DNS ::ffff:8.8.8.8")
	if a != b || !strings.Contains(a, "ip-") {
		t.Fatalf("unstable mapped IP label: %s / %s", a, b)
	}
	if r.Redact("DNS 8.8.8.8") != "DNS 8.8.8.8" {
		t.Fatal("ordinary logs changed")
	}
}

func TestReportReviewEngineVersions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable fixture; Windows covered by cross-vet")
	}
	_, targets := reportHTTPFixture(t)
	a := newReportFixture(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "luch-core"), []byte("#!/bin/sh\nprintf 'luch-core fixture-luch (Xray fixture-embedded)\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	a.opt.Luch = &core.Luch{Dir: dir}
	for _, engine := range []string{"luch", "xray", ""} {
		a.st.Settings.Engine = engine
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		path, err := a.exportReport(ctx, targets, []string{t.TempDir()})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		name, version := engine, "fixture-1.0"
		if engine == "luch" {
			version = "fixture-luch (Xray fixture-embedded)"
		}
		if name == "" {
			name = "xray"
		}
		for _, want := range []string{"Основное ядро (" + name + "): " + version,
			"xray.exe: fixture-1.0", "sing-box: fixture-1.0", "luch-core: fixture-luch (Xray fixture-embedded)"} {
			if !strings.Contains(string(raw), want) {
				t.Fatalf("missing %q:\n%s", want, raw)
			}
		}
	}
}
