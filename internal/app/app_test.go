package app

import (
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	in := `vless://22222222-2222-4222-8222-222222222222@1.2.3.4:443?pbk=abc#x ` +
		`fetch https://panel.example/sub/SECRETTOKEN failed, id 11111111-1111-4111-8111-111111111111 ` +
		`{"password":"hunter2","auth":"hy2pass"} ?token=XYZ`
	out := Redact(in)
	for _, bad := range []string{"2222-4222", "SECRETTOKEN", "11111111-1111", "hunter2", "hy2pass", "XYZ", "pbk=abc"} {
		if strings.Contains(out, bad) {
			t.Fatalf("leaked %q in %s", bad, out)
		}
	}
}

func TestLogRing(t *testing.T) {
	r := newLogRing(3)
	for i := 0; i < 5; i++ {
		r.add("t", strings.Repeat("x", i+1))
	}
	got := r.last(0)
	if len(got) != 3 || !strings.HasSuffix(got[2], "xxxxx") {
		t.Fatalf("%v", got)
	}
}
