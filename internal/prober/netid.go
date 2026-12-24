package prober

import (
	"crypto/sha256"
	"encoding/hex"
)

// NetworkID names the network we are on (default interface and gateway), so probe results
// are remembered per network: home Wi-Fi and mobile hotspot block different things.
// It is a hash, the raw gateway and adapter are not stored.
func NetworkID() string {
	raw := networkFingerprint()
	if raw == "" {
		return "unknown"
	}
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:8])
}
