package app

import (
	"crypto/sha256"
	"encoding/hex"

	"luch/internal/brand"
)

// HWID is a stable per-device id sent to the panel only when SendHWID is on. It is a hash
// of the OS machine id, not the id itself.
func HWID() string {
	raw := machineID()
	if raw == "" {
		return ""
	}
	h := sha256.Sum256([]byte(brand.ID + ":" + raw))
	return hex.EncodeToString(h[:16])
}
