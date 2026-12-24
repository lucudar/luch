// Package tun gives TUN mode what it needs from the OS besides the core itself: a check for
// administrator rights and kill switch filters that our process holds (not Xray: its WFP
// filters vanish with its process, see CONTRACT.md).
//
// Since 0.3.0 the whole app runs elevated for TUN (internal/elevate restarts it through
// UAC), so the core runs as our own child with the same runner as in proxy mode. The 0.2.0
// helper task and its pipe are gone.
//
// Windows: filters live in a dynamic WFP session of this process; if the app dies, Windows
// removes them and the network opens (agreed behaviour). Linux: no filters (noGuard).
package tun

import (
	"context"
	"errors"
	"net/netip"
)

// Options say what the kill switch lets through.
type Options struct {
	// Apps are executables that may still reach the network while the switch is closed
	// (core/xray.exe, core/sing-box.exe).
	Apps []string
	// TunName is the TUN adapter; while it exists, traffic through it stays allowed, so a
	// closed switch during a sing-box session still lets the tunnel work.
	TunName string
	// TunLocal are the TUN adapter's own address prefixes. Connections from these addresses
	// go through the adapter (Windows' strong host model), so they stay allowed even when
	// the core recreates the adapter while the switch is closed (TunName's LUID is read once,
	// at Block, and a new adapter may get a new one).
	TunLocal []netip.Prefix
	// PermitTunAll (the kill switch is on): every connection from TunLocal gets a hard
	// permit at the connect layers for the whole session, not only DNS. Xray's "block all"
	// permits traffic "through the TUN" only when the next-hop interface is the TUN as well,
	// and when Windows authorizes an established flow again on an arriving packet that does
	// not match: windows-check tunreauth saw TCP downloads through the TUN aborted
	// ("block all", direction IN, reauthReason 3) right after connecting.
	PermitTunAll bool
}

// Guard is the kill switch: Block closes the network for everything except loopback, the
// local network, DHCP, the TUN adapter and the cores; Unblock opens it again.
type Guard interface {
	Block() error
	Unblock() error
	Blocked() bool
}

// Elevated is a session with administrator rights.
type Elevated interface {
	// Guard is the kill switch held by this session.
	Guard() Guard
	// Close removes the filters.
	Close() error
}

// ErrNeedAdmin means TUN needs the app to run as administrator (root on Linux).
var ErrNeedAdmin = errors.New("для режима TUN нужны права администратора")

// ErrNeedSetup is the 0.2.0 name of ErrNeedAdmin.
var ErrNeedSetup = ErrNeedAdmin

// Open returns an elevated session, or ErrNeedAdmin without rights.
func Open(ctx context.Context, o Options) (Elevated, error) { return open(ctx, o) }
