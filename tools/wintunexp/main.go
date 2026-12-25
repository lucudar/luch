//go:build windows

// wintunexp: why does luch-core take ~2 s to bring the TUN up when the previous adapter
// went less than ~1 s ago, while xray.exe does not? Measures, step by step, creating and
// configuring a Wintun adapter as Xray does (same name-derived GUID, same calls), after
// the previous one was closed in different ways.
package main

import (
	"bufio"
	"crypto/md5"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const name = "LuchExp"

type tunObj struct {
	ad   *wintun.Adapter
	sess wintun.Session
	luid winipcfg.LUID
}

type step struct {
	N  string  `json:"n"`
	Ms float64 `json:"ms"`
	E  string  `json:"e,omitempty"`
}

func timed(steps *[]step, n string, f func() error) error {
	t := time.Now()
	err := f()
	s := step{N: n, Ms: float64(time.Since(t).Microseconds()) / 1000}
	if err != nil {
		s.E = err.Error()
	}
	*steps = append(*steps, s)
	return err
}

func guid() *windows.GUID {
	sum := md5.Sum([]byte(name))
	return (*windows.GUID)(unsafe.Pointer(&sum[0]))
}

func open(randomGUID bool) (*tunObj, []step, error) {
	var st []step
	t := &tunObj{}
	var err error
	_ = timed(&st, "OpenAdapter", func() error {
		a, e := wintun.OpenAdapter(name)
		if e == nil {
			t.ad = a
		}
		return e
	})
	if t.ad == nil {
		g := guid()
		if randomGUID {
			ng, _ := windows.GenerateGUID()
			g = &ng
		}
		if err = timed(&st, "CreateAdapter", func() error {
			a, e := wintun.CreateAdapter(name, "Luch experiment", g)
			t.ad = a
			return e
		}); err != nil {
			return nil, st, err
		}
	}
	if err = timed(&st, "StartSession", func() error {
		s, e := t.ad.StartSession(0x800000)
		t.sess = s
		return e
	}); err != nil {
		return nil, st, err
	}
	t.luid = winipcfg.LUID(t.ad.LUID())
	routes4 := []*winipcfg.RouteData{
		{Destination: netip.MustParsePrefix("0.0.0.0/1"), NextHop: netip.IPv4Unspecified()},
		{Destination: netip.MustParsePrefix("128.0.0.0/1"), NextHop: netip.IPv4Unspecified()},
	}
	routes6 := []*winipcfg.RouteData{{Destination: netip.MustParsePrefix("::/1"), NextHop: netip.IPv6Unspecified()},
		{Destination: netip.MustParsePrefix("8000::/1"), NextHop: netip.IPv6Unspecified()}}
	for _, fam := range []struct {
		f      winipcfg.AddressFamily
		tag    string
		routes []*winipcfg.RouteData
		addr   netip.Prefix
		dns    netip.Addr
	}{
		{windows.AF_INET, "4", routes4, netip.MustParsePrefix("172.29.0.1/30"), netip.MustParseAddr("172.29.0.2")},
		{windows.AF_INET6, "6", routes6, netip.MustParsePrefix("fdfe:dcba:9871::1/126"), netip.MustParseAddr("fdfe:dcba:9871::2")},
	} {
		if err = timed(&st, "SetRoutes"+fam.tag, func() error { return t.luid.SetRoutesForFamily(fam.f, fam.routes) }); err != nil {
			return t, st, err
		}
		if err = timed(&st, "SetIPs"+fam.tag, func() error { return t.luid.SetIPAddressesForFamily(fam.f, []netip.Prefix{fam.addr}) }); err != nil {
			return t, st, err
		}
		if err = timed(&st, "IPInterfaceSet"+fam.tag, func() error {
			ipif, e := t.luid.IPInterface(fam.f)
			if e != nil {
				return e
			}
			ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
			ipif.DadTransmits = 0
			ipif.ManagedAddressConfigurationSupported = false
			ipif.OtherStatefulConfigurationSupported = false
			ipif.NLMTU = 1500
			ipif.UseAutomaticMetric = false
			ipif.Metric = 0
			return ipif.Set()
		}); err != nil {
			return t, st, err
		}
		if err = timed(&st, "SetDNS"+fam.tag, func() error { return t.luid.SetDNS(fam.f, []netip.Addr{fam.dns}, nil) }); err != nil {
			return t, st, err
		}
	}
	return t, st, nil
}

func (t *tunObj) close(flush bool) []step {
	var st []step
	if flush {
		_ = timed(&st, "Flush", func() error {
			for _, f := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
				t.luid.FlushRoutes(f)
				t.luid.FlushIPAddresses(f)
				t.luid.FlushDNS(f)
			}
			return nil
		})
	}
	_ = timed(&st, "SessionEnd", func() error { t.sess.End(); return nil })
	_ = timed(&st, "AdapterClose", func() error { return t.ad.Close() })
	return st
}

func sum(st []step) float64 {
	var s float64
	for _, x := range st {
		s += x.Ms
	}
	return s
}

type result struct {
	Scenario string  `json:"scenario"`
	GapMs    int     `json:"gap_ms"`
	Round    int     `json:"round"`
	UpMs     float64 `json:"up_ms"`
	DownMs   float64 `json:"down_ms"`
	Up       []step  `json:"up"`
	Down     []step  `json:"down"`
	Err      string  `json:"err,omitempty"`
}

// child: open, print the steps as JSON, then wait: stdin closed -> graceful close and exit.
func child(flush, randomGUID bool) {
	t, st, err := open(randomGUID)
	b, _ := json.Marshal(map[string]any{"up": st, "err": fmt.Sprint(err)})
	fmt.Println("READY " + string(b))
	bufio.NewReader(os.Stdin).ReadString('\n')
	if t != nil {
		d := t.close(flush)
		b, _ = json.Marshal(d)
		fmt.Fprintln(os.Stderr, "DOWN "+string(b))
	}
	os.Exit(0)
}

func runChild(kill, flush, randomGUID bool) (up []step, upMs, downMs float64, err error) {
	args := []string{"-child"}
	if !flush {
		args = append(args, "-noflush")
	}
	if randomGUID {
		args = append(args, "-random")
	}
	cmd := exec.Command(os.Args[0], args...)
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	t0 := time.Now()
	if err = cmd.Start(); err != nil {
		return
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	upMs = float64(time.Since(t0).Microseconds()) / 1000
	var r struct {
		Up  []step `json:"up"`
		Err string `json:"err"`
	}
	_ = json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(line), "READY ")), &r)
	up = r.Up
	if r.Err != "<nil>" {
		err = fmt.Errorf("%s", r.Err)
	}
	time.Sleep(time.Second)
	t1 := time.Now()
	if kill {
		_ = cmd.Process.Kill()
	} else {
		_ = in.Close()
	}
	_ = cmd.Wait()
	downMs = float64(time.Since(t1).Microseconds()) / 1000
	return
}

func adapterGone() bool {
	a, err := wintun.OpenAdapter(name)
	if err == nil {
		a.Close()
		return false
	}
	return true
}

func main() {
	isChild := flag.Bool("child", false, "")
	noflush := flag.Bool("noflush", false, "")
	random := flag.Bool("random", false, "")
	rounds := flag.Int("rounds", 4, "")
	xrayBin := flag.String("xray", "", "xray.exe: compare the real cores instead")
	luchBin := flag.String("luch", "", "luch-core.exe")
	flag.Parse()
	if *xrayBin != "" {
		binExperiment(*xrayBin, *luchBin, *rounds)
		return
	}
	if *isChild {
		child(!*noflush, *random)
		return
	}
	enc := json.NewEncoder(os.Stdout)
	all := map[string][]float64{}
	scen := []string{"inproc-graceful", "inproc-noflush", "child-graceful", "child-kill", "inproc-graceful-randomguid", "child-kill-randomguid"}
	for _, gap := range []int{700, 1200, 3000} {
		for _, sc := range scen {
			// warm-up so the first measured round also follows a removal of the same kind
			for r := 0; r <= *rounds; r++ {
				res := result{Scenario: sc, GapMs: gap, Round: r}
				rnd := strings.HasSuffix(sc, "randomguid")
				switch {
				case strings.HasPrefix(sc, "inproc"):
					t0 := time.Now()
					t, st, err := open(rnd)
					res.UpMs = float64(time.Since(t0).Microseconds()) / 1000
					res.Up = st
					if err != nil {
						res.Err = err.Error()
					}
					time.Sleep(time.Second)
					if t != nil {
						t1 := time.Now()
						res.Down = t.close(sc != "inproc-noflush")
						res.DownMs = float64(time.Since(t1).Microseconds()) / 1000
					}
				default:
					up, u, d, err := runChild(strings.HasPrefix(sc, "child-kill"), true, rnd)
					res.Up, res.UpMs, res.DownMs = up, u, d
					if err != nil {
						res.Err = err.Error()
					}
				}
				// when the adapter is gone after the teardown (poll every 20 ms, 5 s max)
				t2 := time.Now()
				for !adapterGone() && time.Since(t2) < 5*time.Second {
					time.Sleep(20 * time.Millisecond)
				}
				goneMs := time.Since(t2).Milliseconds()
				enc.Encode(map[string]any{"r": res, "gone_after_ms": goneMs})
				if r > 0 {
					k := fmt.Sprintf("gap %4d ms  %-28s", gap, sc)
					all[k] = append(all[k], res.UpMs)
				}
				time.Sleep(time.Duration(gap) * time.Millisecond)
			}
		}
	}
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("SUMMARY up (create+configure) ms, rounds after a warm-up:")
	for _, k := range keys {
		v := append([]float64(nil), all[k]...)
		sort.Float64s(v)
		fmt.Printf("%s median %7.0f  all %v\n", k, v[len(v)/2], v)
	}
}
