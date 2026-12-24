package prober

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"luch/internal/model"
)

func TestClassify(t *testing.T) {
	o := Options{}.withDefaults()
	cases := []struct {
		name string
		r    Result
		want string
	}{
		{"ok", Result{Status: 200, Bytes: 128 << 10, Complete: true, BodyTime: 100 * time.Millisecond, FirstByteMs: 200}, model.ProbeOK},
		{"slow speed", Result{Status: 200, Bytes: 128 << 10, Complete: true, BodyTime: 10 * time.Second}, model.ProbeSlow},
		{"slow first byte", Result{Status: 200, Bytes: 128 << 10, Complete: true, BodyTime: 50 * time.Millisecond, FirstByteMs: 9000}, model.ProbeSlow},
		{"frozen at 16K", Result{Status: 200, Bytes: 15 << 10, Stalled: true, BodyTime: time.Second}, model.ProbeFrozen},
		{"cut off", Result{Status: 200, Bytes: 3000, Err: errors.New("reset")}, model.ProbeBlocked},
		{"down", Result{DirectChecked: true, DirectErr: errors.New("refused"), Err: errors.New("EOF")}, model.ProbeDown},
		{"blocked: tcp ok, tunnel dead", Result{DirectChecked: true, Err: errors.New("EOF")}, model.ProbeBlocked},
		{"test host error", Result{Status: 503}, model.ProbeUnknown},
		{"headers then nothing", Result{Status: 200, Stalled: true}, model.ProbeFrozen},
	}
	for _, c := range cases {
		got, reason, _ := Classify(c.r, o)
		if got != c.want {
			t.Errorf("%s: got %s (%s), want %s", c.name, got, reason, c.want)
		}
		if got != model.ProbeOK && reason == "" {
			t.Errorf("%s: no reason", c.name)
		}
	}
	_, reason, _ := Classify(Result{Status: 200, Bytes: 16 << 10, Stalled: true}, o)
	if !strings.Contains(reason, "16 КБ") {
		t.Errorf("frozen reason should name the size: %s", reason)
	}
}

func TestRankPrefersOtherFamilyAfterFreeze(t *testing.T) {
	a := model.Server{ID: "a", Transport: "tcp", Security: "reality"}
	b := model.Server{ID: "b", Transport: "xhttp", Security: "tls"}
	c := model.Server{ID: "c", Transport: "raw", Security: "reality"}
	d := model.Server{ID: "d", Transport: "ws", Security: "tls", Unsupported: "x"}
	e := model.Server{ID: "e", Transport: "grpc", Security: "tls"}
	probes := map[string]model.Probe{
		"a": {State: model.ProbeFrozen},
		"b": {State: model.ProbeSlow, Kbps: 2000, FirstByteMs: 900},
		"c": {State: model.ProbeOK, Kbps: 90000, FirstByteMs: 30},
		"e": {State: model.ProbeDown},
	}
	got := Rank([]model.Server{a, b, c, d, e}, probes, map[string]bool{Family(a): true})
	ids := []string{}
	for _, s := range got {
		ids = append(ids, s.ID)
	}
	if strings.Join(ids, ",") != "b,c,a,e" {
		t.Fatalf("rank = %v", ids)
	}
	got = Rank([]model.Server{a, b, c}, probes, nil)
	if got[0].ID != "c" {
		t.Fatalf("without avoid the fastest wins, got %s", got[0].ID)
	}
}

func TestBuildProbeConfig(t *testing.T) {
	ok := model.Server{ID: "1", Outbound: json.RawMessage(`{"protocol":"vless","tag":"x","settings":{},"streamSettings":{"sockopt":{"dialerProxy":"y"}}}`)}
	full := model.Server{ID: "2", FullConfig: json.RawMessage(`{"outbounds":[{"protocol":"freedom"},{"protocol":"trojan","settings":{}}]}`)}
	bad := model.Server{ID: "3"}
	cfg, badIdx := BuildProbeConfig([]model.Server{ok, full, bad}, []int{1001, 1002, 1003}, nil, "u", "p", "eth0")
	if len(badIdx) != 1 || badIdx[2] == "" {
		t.Fatalf("bad = %v", badIdx)
	}
	var m struct {
		Inbounds  []map[string]any `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(cfg, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Inbounds) != 2 || len(m.Outbounds) != 3 {
		t.Fatalf("in=%d out=%d", len(m.Inbounds), len(m.Outbounds))
	}
	if m.Outbounds[1]["protocol"] != "trojan" {
		t.Fatalf("full config outbound not picked: %v", m.Outbounds[1])
	}
	so := m.Outbounds[0]["streamSettings"].(map[string]any)["sockopt"].(map[string]any)
	if _, has := so["dialerProxy"]; has || so["interface"] != "eth0" {
		t.Fatalf("sockopt = %v", so)
	}
	if m.Inbounds[0]["listen"] != "127.0.0.1" {
		t.Fatal("probe inbound must be loopback only")
	}
}
