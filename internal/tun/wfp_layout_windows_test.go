//go:build windows && amd64

package tun

import (
	"testing"
	"unsafe"
)

// Expected sizes/offsets are from the Windows SDK fwpmtypes.h and fwptypes.h with
// the standard Windows amd64 ABI (8-byte pointers, default packing 8). Independently
// cross-checked with _Static_assert(sizeof/offsetof(...)) using MinGW-w64 C headers.
func TestWFPLayoutsAMD64(t *testing.T) {
	sizes := map[string][2]uintptr{
		"FWPM_DISPLAY_DATA0": {unsafe.Sizeof(wfpDisplay{}), 16}, "FWP_BYTE_BLOB": {unsafe.Sizeof(wfpBlob{}), 16},
		"FWP_VALUE0": {unsafe.Sizeof(wfpValue{}), 16}, "FWPM_SESSION0": {unsafe.Sizeof(wfpSession{}), 72},
		"FWPM_SUBLAYER0": {unsafe.Sizeof(wfpSublayer{}), 72}, "FWPM_FILTER_CONDITION0": {unsafe.Sizeof(wfpCondition{}), 40},
		"FWPM_ACTION0": {unsafe.Sizeof(wfpAction{}), 20}, "FWPM_FILTER0": {unsafe.Sizeof(wfpFilter{}), 200},
		"FWP_V4_ADDR_AND_MASK": {unsafe.Sizeof(wfpV4Mask{}), 8}, "FWP_V6_ADDR_AND_MASK": {unsafe.Sizeof(wfpV6Mask{}), 17},
	}
	for n, p := range sizes {
		if p[0] != p[1] {
			t.Errorf("%s: size %d, want %d", n, p[0], p[1])
		}
	}
	offsets := map[string][2]uintptr{
		"filter.provider": {unsafe.Offsetof(wfpFilter{}.Provider), 40}, "filter.weight": {unsafe.Offsetof(wfpFilter{}.Weight), 96},
		"filter.conditions": {unsafe.Offsetof(wfpFilter{}.Conditions), 120}, "filter.action": {unsafe.Offsetof(wfpFilter{}.Action), 128},
		"filter.context": {unsafe.Offsetof(wfpFilter{}.Context), 152}, "filter.reserved": {unsafe.Offsetof(wfpFilter{}.Reserved), 168},
		"filter.id": {unsafe.Offsetof(wfpFilter{}.ID), 176}, "filter.effectiveWeight": {unsafe.Offsetof(wfpFilter{}.EffectiveWeight), 184},
		"condition.value": {unsafe.Offsetof(wfpCondition{}.Value), 24}, "value.union": {unsafe.Offsetof(wfpValue{}.Value), 8},
		"session.sid": {unsafe.Offsetof(wfpSession{}.SID), 48}, "sublayer.provider": {unsafe.Offsetof(wfpSublayer{}.Provider), 40},
	}
	for n, p := range offsets {
		if p[0] != p[1] {
			t.Errorf("%s: offset %d, want %d", n, p[0], p[1])
		}
	}
}
func TestIsElevated(t *testing.T) { t.Logf("process token elevated: %v", IsElevated()) }
