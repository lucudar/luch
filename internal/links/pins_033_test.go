package links

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestCertificatePinSets033(t *testing.T) {
	a, b := strings.Repeat("01", 32), strings.Repeat("02", 32)
	for _, tc := range []struct {
		in, want string
	}{
		{a, a}, {strings.ToUpper(a), a},
		{strings.TrimSuffix(strings.Repeat("01:", 32), ":"), a},
		{base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x01", 32))), a},
		{b + "," + a + "," + b, a + "," + b},
		{" " + b + " , " + a + " ", a + "," + b},
		{"", ""}, {a + ",", ""}, {"," + a, ""}, {a + ",," + b, ""},
		{a + ",private-invalid-fingerprint", ""}, {strings.Repeat("00", 31), ""},
		{strings.Repeat(a+",", 256) + a, ""},
	} {
		got, ok := certificatePins(tc.in)
		if ok != (tc.want != "") || got != tc.want {
			t.Fatalf("pin-set normalization differs: valid=%v, normalized length=%d", ok, len(got))
		}
	}
}
