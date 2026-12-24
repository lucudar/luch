package core

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

func TestParseDgst(t *testing.T) {
	d := "MD5= 16adb44abe4a1306b8768a174dce889e\nSHA2-256= 70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e\n"
	got, err := ParseDgst([]byte(d))
	if err != nil || got != "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := ParseDgst([]byte("MD5= x")); err == nil {
		t.Fatal("want error")
	}
}

func TestQueryStatsDecode(t *testing.T) {
	stat := func(name string, v int64) []byte {
		var b []byte
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendString(b, name)
		b = protowire.AppendTag(b, 2, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(v))
		return b
	}
	var resp []byte
	for name, v := range map[string]int64{
		"outbound>>>luch-proxy>>>traffic>>>uplink":    100,
		"outbound>>>luch-proxy>>>traffic>>>downlink":  900,
		"outbound>>>luch-direct>>>traffic>>>downlink": 5000,
		"outbound>>>luch-fragment>>>traffic>>>uplink": 100,
	} {
		resp = protowire.AppendTag(resp, 1, protowire.BytesType)
		resp = protowire.AppendBytes(resp, stat(name, v))
	}
	m, err := parseQueryStats(resp)
	if err != nil || len(m) != 4 {
		t.Fatalf("%v %v", m, err)
	}
	up, down := SumProxyTraffic(m)
	if up != 100 || down != 900 {
		t.Fatalf("up=%d down=%d", up, down)
	}
}

func TestAssetNames(t *testing.T) {
	if n, _ := XrayAssetName("windows", "amd64"); n != "Xray-windows-64.zip" {
		t.Fatal(n)
	}
	if _, err := XrayAssetName("plan9", "amd64"); err == nil {
		t.Fatal("want error")
	}
}
