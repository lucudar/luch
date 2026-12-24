//go:build windows

package store

import (
	"bytes"
	"testing"
)

func TestDPAPIRoundTrip(t *testing.T) {
	p := DefaultProtector()
	if p.Name() != "DPAPI" {
		t.Fatalf("protector %s", p.Name())
	}
	secret := []byte(`{"url":"https://panel.example/sub/TOKEN"}`)
	enc, err := p.Protect(secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, []byte("TOKEN")) {
		t.Fatal("not encrypted")
	}
	dec, err := p.Unprotect(enc)
	if err != nil || !bytes.Equal(dec, secret) {
		t.Fatalf("round trip: %v", err)
	}
	enc[len(enc)-1] ^= 1
	if _, err := p.Unprotect(enc); err == nil {
		t.Fatal("tampered blob accepted")
	}
}
