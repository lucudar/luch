//go:build windows

package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Native layouts follow Microsoft Windows SDK fwpmtypes.h / fwptypes.h (FWPM_*0,
// FWP_VALUE0, FWP_CONDITION_VALUE0). Unions use their full native size and alignment.
// In particular FWPM_FILTER0's context union is 16 bytes, aligned to 8, not UINT64.
// wfp_layout_windows_test.go records sizeof AND offsets for the Windows amd64 ABI.
type wfpDisplay struct{ Name, Description *uint16 }
type wfpBlob struct {
	Size uint32
	Data *byte
}
type wfpValue struct {
	Type  uint32
	Value uintptr
}
type wfpSession struct {
	Key              windows.GUID
	Display          wfpDisplay
	Flags, Wait, PID uint32
	SID              *windows.SID
	Username         *uint16
	Kernel           int32
}
type wfpSublayer struct {
	Key      windows.GUID
	Display  wfpDisplay
	Flags    uint16
	Provider *windows.GUID
	Data     wfpBlob
	Weight   uint16
}
type wfpCondition struct {
	Field windows.GUID
	Match uint32
	Value wfpValue
}
type wfpAction struct {
	Type uint32
	Key  windows.GUID
}
type wfpFilter struct {
	Key             windows.GUID
	Display         wfpDisplay
	Flags           uint32
	Provider        *windows.GUID
	Data            wfpBlob
	Layer, Sublayer windows.GUID
	Weight          wfpValue
	Count           uint32
	Conditions      *wfpCondition
	Action          wfpAction
	Context         [2]uint64
	Reserved        *windows.GUID
	ID              uint64
	EffectiveWeight wfpValue
}
type wfpV4Mask struct{ Addr, Mask uint32 }
type wfpV6Mask struct {
	Addr   [16]byte
	Prefix uint8
}

var wfpDLL = windows.NewLazySystemDLL("fwpuclnt.dll")
var (
	wfpOpen   = wfpDLL.NewProc("FwpmEngineOpen0")
	wfpClose  = wfpDLL.NewProc("FwpmEngineClose0")
	wfpSubAdd = wfpDLL.NewProc("FwpmSubLayerAdd0")
	wfpAdd    = wfpDLL.NewProc("FwpmFilterAdd0")
	wfpDelete = wfpDLL.NewProc("FwpmFilterDeleteById0")
	wfpBegin  = wfpDLL.NewProc("FwpmTransactionBegin0")
	wfpCommit = wfpDLL.NewProc("FwpmTransactionCommit0")
	wfpAbort  = wfpDLL.NewProc("FwpmTransactionAbort0")
	wfpAppID  = wfpDLL.NewProc("FwpmGetAppIdFromFileName0")
	wfpFree   = wfpDLL.NewProc("FwpmFreeMemory0")
)

//go:uintptrescapes
func wfpCall(p *windows.LazyProc, args ...uintptr) error {
	r, _, _ := p.Call(args...)
	if r != 0 {
		return fmt.Errorf("%s: %w", p.Name, syscall.Errno(r))
	}
	return nil
}
func guid(s string) windows.GUID {
	g, e := windows.GUIDFromString("{" + s + "}")
	if e != nil {
		panic(e)
	}
	return g
}

// GUIDs from Microsoft Windows SDK fwpmu.h, not private Xray filter identifiers.
var wfpLayers = []windows.GUID{
	guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"), // AUTH_CONNECT_V4
	guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), // AUTH_RECV_ACCEPT_V4
	guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"), // AUTH_CONNECT_V6
	guid("a3b42c97-9f04-4672-b87e-cee9c483257f"), // AUTH_RECV_ACCEPT_V6
}
var (
	fieldRemote     = guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
	fieldProtocol   = guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
	fieldLocalPort  = guid("0c1ba1af-5765-453f-af22-a8f791ac775b")
	fieldRemotePort = guid("c35a604d-d22b-4e1a-91b4-68f674ee674b")
	fieldFlags      = guid("632ce23b-5167-435c-86d7-e903684aa80c")
	fieldApp        = guid("d78e1e87-8644-4ea5-9437-d809ecefc971")
	fieldLocalIface = guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4") // FWPM_CONDITION_IP_LOCAL_INTERFACE
	fieldLocalAddr  = guid("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957") // FWPM_CONDITION_IP_LOCAL_ADDRESS
)

var procAliasToLuid = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceAliasToLuid")

// interfaceLUID finds an adapter by its name ("Luch"); 0 if it does not exist now.
func interfaceLUID(alias string) uint64 {
	if alias == "" {
		return 0
	}
	p, err := windows.UTF16PtrFromString(alias)
	if err != nil {
		return 0
	}
	var luid uint64
	if r, _, _ := procAliasToLuid.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&luid))); r != 0 {
		return 0
	}
	return luid
}

const (
	wfpPermit = 0x1002
	wfpBlock  = 0x1001
)

type wfpGuard struct {
	mu       sync.Mutex
	engine   windows.Handle
	sublayer windows.GUID
	ids      []uint64 // the kill switch filters (Block/Unblock)
	dnsIDs   []uint64 // permitTun, for the whole session
	paths    []string
	tunName  string
	tunLocal []netip.Prefix
	blocked  bool
}

func newWFPGuard(paths []string, tunName string, tunLocal []netip.Prefix, permitAll bool) (*wfpGuard, error) {
	key, e := windows.GenerateGUID()
	if e != nil {
		return nil, e
	}
	g := &wfpGuard{sublayer: key, paths: paths, tunName: tunName, tunLocal: tunLocal}
	name, _ := windows.UTF16PtrFromString("Luch network guard")
	s := wfpSession{Flags: 1, Display: wfpDisplay{Name: name}} // FWPM_SESSION_FLAG_DYNAMIC
	if e = wfpCall(wfpOpen, 0, 10, 0, uintptr(unsafe.Pointer(&s)), uintptr(unsafe.Pointer(&g.engine))); e != nil {
		return nil, e
	} // RPC_C_AUTHN_WINNT=10
	sub := wfpSublayer{Key: key, Display: wfpDisplay{Name: name}, Weight: 0xffff}
	if e = wfpCall(wfpSubAdd, uintptr(g.engine), uintptr(unsafe.Pointer(&sub)), 0); e != nil {
		_ = g.close()
		return nil, e
	}
	if e = g.permitTun(permitAll); e != nil {
		_ = g.close()
		return nil, e
	}
	return g, nil
}

// permitTun: DNS (ports 53 and 853) from the TUN's own addresses gets a hard permit for
// the whole session, kill switch or not. Xray's "block 53" (autoSystemWfpBlockLeak=dns, its
// own sublayer) permits traffic "through the TUN" only when both the local and the next-hop
// interface are the TUN; when Windows authorizes a flow again after any change of WFP policy
// (a firewall rule, another program's filters, our kill switch), the answer coming in does
// not match that permit and is dropped: windows-check 51676411920 showed "Xray TUN: block 53"
// dropping TUN DNS answers (direction IN, reauthReason 1) while our filters permitted them.
// A hard permit (FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT) in our sublayer, which is created
// before the core's, keeps lower sublayers from overriding it. It only matches connections
// whose local address is the TUN's, so DNS outside the TUN stays blocked as before.
// all (the kill switch is on): every connection from the TUN's addresses gets the same hard
// permit at the two connect layers. Xray's "block all" aborted TCP downloads through the TUN
// on such a reauthorization (windows-check tunreauth: direction IN, reauthReason 3, layer
// ALE_AUTH_CONNECT_V4). Connections from outside to the TUN's address (the accept layers)
// keep the ordinary rules. A connection whose local address is the TUN's leaves through the
// TUN (strong host model), so nothing outside the tunnel is opened.
func (g *wfpGuard) permitTun(all bool) error {
	if len(g.tunLocal) == 0 {
		return nil
	}
	if e := wfpCall(wfpBegin, uintptr(g.engine), 0); e != nil {
		return e
	}
	committed := false
	defer func() {
		if !committed {
			_ = wfpCall(wfpAbort, uintptr(g.engine))
		}
	}()
	for i, layer := range wfpLayers {
		for _, prefix := range g.tunLocal {
			if prefix.Addr().Is4() != (i < 2) {
				continue
			}
			v, root := addrMask(prefix)
			// Conditions on the same field match when any of them does: port 53 or 853.
			cond := []wfpCondition{{Field: fieldLocalAddr, Value: v},
				{Field: fieldRemotePort, Value: wfpValue{Type: 2, Value: 53}},
				{Field: fieldRemotePort, Value: wfpValue{Type: 2, Value: 853}}}
			id, e := g.addFilter(layer, wfpPermit, wfpFlagClearActionRight, 1000, "Luch: DNS through the TUN", cond, root)
			if e != nil {
				return e
			}
			g.dnsIDs = append(g.dnsIDs, id)
			if all && (i == 0 || i == 2) { // AUTH_CONNECT_V4, AUTH_CONNECT_V6
				id, e = g.addFilter(layer, wfpPermit, wfpFlagClearActionRight, 1000, "Luch: traffic through the TUN", cond[:1], root)
				if e != nil {
					return e
				}
				g.dnsIDs = append(g.dnsIDs, id)
			}
		}
	}
	if e := wfpCall(wfpCommit, uintptr(g.engine)); e != nil {
		g.dnsIDs = nil
		return e
	}
	committed = true
	return nil
}
func (g *wfpGuard) add(layer windows.GUID, action uint32, conditions []wfpCondition, roots ...any) error {
	weight := uint64(100)
	if action == wfpBlock {
		weight = 1
	}
	id, e := g.addFilter(layer, action, 0, weight, "Luch kill switch", conditions, roots...)
	if e == nil {
		g.ids = append(g.ids, id)
	}
	return e
}

// FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT: a hard permit, lower sublayers cannot override it.
const wfpFlagClearActionRight = 0x8

func (g *wfpGuard) addFilter(layer windows.GUID, action, flags uint32, weightV uint64, display string, conditions []wfpCondition, roots ...any) (uint64, error) {
	// FWP_VALUE0 stores pointers as union bits. Pin those Go allocations so
	// stack growth or GC cannot invalidate the uintptr while the native call runs.
	var pins runtime.Pinner
	defer pins.Unpin()
	for _, root := range roots {
		pins.Pin(root)
	}
	name, _ := windows.UTF16PtrFromString(display)
	weight := weightV
	pins.Pin(&weight)
	f := wfpFilter{Display: wfpDisplay{Name: name}, Flags: flags, Layer: layer, Sublayer: g.sublayer, Weight: wfpValue{Type: 4, Value: uintptr(unsafe.Pointer(&weight))}, Count: uint32(len(conditions)), Action: wfpAction{Type: action}}
	if len(conditions) > 0 {
		f.Conditions = &conditions[0]
	}
	var id uint64
	e := wfpCall(wfpAdd, uintptr(g.engine), uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(weight)
	runtime.KeepAlive(conditions)
	runtime.KeepAlive(roots)
	return id, e
}
func (g *wfpGuard) Block() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.engine == 0 {
		return fmt.Errorf("WFP guard closed")
	}
	if g.blocked {
		return nil
	}
	var apps []*wfpBlob
	defer func() {
		for _, app := range apps {
			wfpFree.Call(uintptr(unsafe.Pointer(&app)))
		}
	}()
	for _, p := range g.paths {
		path, e := windows.UTF16PtrFromString(p)
		if e != nil {
			return e
		}
		var app *wfpBlob
		// A missing file (sing-box not shipped) cannot get an app ID: skip it.
		if e = wfpCall(wfpAppID, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&app))); e != nil {
			continue
		}
		apps = append(apps, app)
	}
	tunLUID := interfaceLUID(g.tunName)
	var e error
	if e = wfpCall(wfpBegin, uintptr(g.engine), 0); e != nil {
		return e
	}
	committed := false
	defer func() {
		if !committed {
			_ = wfpCall(wfpAbort, uintptr(g.engine))
			g.ids = nil
		}
	}()
	for i, layer := range wfpLayers {
		for _, app := range apps {
			if e = g.add(layer, wfpPermit, []wfpCondition{{Field: fieldApp, Value: wfpValue{Type: 12, Value: uintptr(unsafe.Pointer(app))}}}, app); e != nil {
				return e
			}
		}
		if tunLUID != 0 {
			// Traffic of every program through our TUN stays allowed (FWP_UINT64 = 4).
			luid := new(uint64)
			*luid = tunLUID
			if e = g.add(layer, wfpPermit, []wfpCondition{{Field: fieldLocalIface, Value: wfpValue{Type: 4, Value: uintptr(unsafe.Pointer(luid))}}}, luid); e != nil {
				return e
			}
		}
		// Connections from the TUN's own addresses (FWP_V4_ADDR_MASK / FWP_V6_ADDR_MASK):
		// they hold for an adapter the core creates after Block as well.
		for _, prefix := range g.tunLocal {
			if prefix.Addr().Is4() != (i < 2) {
				continue
			}
			v, root := addrMask(prefix)
			if e = g.add(layer, wfpPermit, []wfpCondition{{Field: fieldLocalAddr, Value: v}}, root); e != nil {
				return e
			}
		}
		// FWP_CONDITION_FLAG_IS_LOOPBACK=1; FWP_MATCH_FLAGS_ALL_SET=6.
		if e = g.add(layer, wfpPermit, []wfpCondition{{Field: fieldFlags, Match: 6, Value: wfpValue{Type: 3, Value: 1}}}); e != nil {
			return e
		}
		local, remote := uint16(68), uint16(67)
		if i >= 2 {
			local, remote = 546, 547
		}
		for _, ports := range [][2]uint16{{local, remote}, {remote, local}} {
			cond := []wfpCondition{{Field: fieldProtocol, Value: wfpValue{Type: 1, Value: 17}}, {Field: fieldLocalPort, Value: wfpValue{Type: 2, Value: uintptr(ports[0])}}, {Field: fieldRemotePort, Value: wfpValue{Type: 2, Value: uintptr(ports[1])}}}
			if e = g.add(layer, wfpPermit, cond); e != nil {
				return e
			}
		}
		networks := []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}
		if i >= 2 {
			networks = []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
		}
		for _, cidr := range networks {
			v, root := addrMask(netip.MustParsePrefix(cidr))
			if e = g.add(layer, wfpPermit, []wfpCondition{{Field: fieldRemote, Value: v}}, root); e != nil {
				return e
			}
		}
		if e = g.add(layer, wfpBlock, nil); e != nil {
			return e
		}
	}
	if e = wfpCall(wfpCommit, uintptr(g.engine)); e != nil {
		return e
	}
	committed = true
	g.blocked = true
	return nil
}

// addrMask is a prefix as an FWP_V4_ADDR_MASK / FWP_V6_ADDR_MASK condition value; root is
// the allocation the value points to (to pin).
func addrMask(prefix netip.Prefix) (wfpValue, any) {
	if prefix.Addr().Is4() {
		a := prefix.Addr().As4()
		mask := &wfpV4Mask{Addr: binary.BigEndian.Uint32(a[:]), Mask: ^uint32(0) << uint(32-prefix.Bits())}
		return wfpValue{Type: 0x100, Value: uintptr(unsafe.Pointer(mask))}, mask
	}
	mask := &wfpV6Mask{Addr: prefix.Addr().As16(), Prefix: uint8(prefix.Bits())}
	return wfpValue{Type: 0x101, Value: uintptr(unsafe.Pointer(mask))}, mask
}

func (g *wfpGuard) Unblock() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.engine == 0 || !g.blocked {
		return nil
	}
	if e := wfpCall(wfpBegin, uintptr(g.engine), 0); e != nil {
		return e
	}
	committed := false
	defer func() {
		if !committed {
			_ = wfpCall(wfpAbort, uintptr(g.engine))
		}
	}()
	for _, id := range g.ids {
		if e := wfpCall(wfpDelete, uintptr(g.engine), uintptr(id)); e != nil {
			return e
		}
	}
	if e := wfpCall(wfpCommit, uintptr(g.engine)); e != nil {
		return e
	}
	committed = true
	g.ids = nil
	g.blocked = false
	return nil
}
func (g *wfpGuard) Blocked() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.blocked }
func (g *wfpGuard) close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.engine == 0 {
		return nil
	}
	e := wfpCall(wfpClose, uintptr(g.engine))
	if e == nil {
		g.engine = 0
		g.ids = nil
		g.dnsIDs = nil
		g.blocked = false
	}
	return e
}
