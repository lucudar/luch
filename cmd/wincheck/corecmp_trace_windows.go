//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"
)

type cmpInterface struct {
	Index        int      `json:"index"`
	Name         string   `json:"name"`
	Flags        string   `json:"flags"`
	Addresses    []string `json:"addresses"`
	AddressError string   `json:"address_error,omitempty"`
}

type cmpAdapterSnapshot struct {
	LookupError    string         `json:"lookup_error,omitempty"`
	EnumerateError string         `json:"enumerate_error,omitempty"`
	NamedIndex     int            `json:"named_index"`
	NamedAddresses []string       `json:"named_addresses"`
	Interfaces     []cmpInterface `json:"interfaces"`
	PIDs           []uint32       `json:"pids"`
}

func cmpAdapterSnapshotNow(servers map[uint32]bool) cmpAdapterSnapshot {
	var s cmpAdapterSnapshot
	s.PIDs, _ = cmpPIDs(servers)
	if n, err := net.InterfaceByName(tunName); err != nil {
		s.LookupError = err.Error()
	} else {
		s.NamedIndex = n.Index
		if addrs, err := n.Addrs(); err != nil {
			s.LookupError = "addresses: " + err.Error()
		} else {
			for _, a := range addrs {
				s.NamedAddresses = append(s.NamedAddresses, a.String())
			}
		}
	}
	if ns, err := net.Interfaces(); err != nil {
		s.EnumerateError = err.Error()
	} else {
		for _, n := range ns {
			it := cmpInterface{Index: n.Index, Name: n.Name, Flags: n.Flags.String()}
			if addrs, err := n.Addrs(); err != nil {
				it.AddressError = err.Error()
			} else {
				for _, a := range addrs {
					it.Addresses = append(it.Addresses, a.String())
				}
			}
			s.Interfaces = append(s.Interfaces, it)
		}
	}
	return s
}

// Trace native interface/address/PID changes while an operation is running,
// including the interval BEFORE Connect returns an error and tears down its core.
// Post-error dumps alone cannot distinguish a probe failure from its cleanup.
func (r cmpRun) trace(op string) func() {
	path := filepath.Join(*outDir, "corecmp-adapters.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		panic(err)
	}
	stop, done, ready := make(chan struct{}), make(chan struct{}), make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		defer f.Close()
		var prev cmpAdapterSnapshot
		first := true
		sample := func() {
			s := cmpAdapterSnapshotNow(r.servers)
			if first || !reflect.DeepEqual(s, prev) {
				row := struct {
					Time       time.Time          `json:"time"`
					ElapsedMS  float64            `json:"elapsed_ms"`
					Slot       int                `json:"slot"`
					Engine     string             `json:"engine"`
					Round      int                `json:"round"`
					KillSwitch bool               `json:"kill_switch"`
					Operation  string             `json:"operation"`
					Snapshot   cmpAdapterSnapshot `json:"snapshot"`
				}{time.Now().UTC(), ms(time.Since(start)), r.slot, r.engine, r.round, r.ks, op, s}
				b, e := json.Marshal(row)
				if e == nil {
					_, e = f.Write(append(b, '\n'))
				}
				if e != nil {
					fail("adapter trace", "%v", e)
				}
				prev = s
				first = false
			}
		}
		sample()
		close(ready)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				sample()
			case <-stop:
				sample()
				_ = f.Sync()
				return
			}
		}
	}()
	<-ready
	var once sync.Once
	closeTrace := func() { once.Do(func() { close(stop); <-done }) }
	atCleanup(closeTrace)
	return closeTrace
}

func (r cmpRun) operationFailure(op string, err error, before cmpIdentity) {
	after := cmpID(r.servers)
	v := map[string]float64{"attempts": 1, "failures": 1, "tun_probe_disappeared": 0}
	if cmpTunDisappeared(err) {
		v["tun_probe_disappeared"] = 1
	}
	r.put(op, v, err, &before, &after)
	// Native traces carry the pre-cleanup observations. A best-effort failure
	// dump supplies Windows' own names/statuses and routes for correlation.
	stamp := fmt.Sprintf("slot%d-round%d-ks%v-%s-%d", r.slot, r.round, r.ks, op, time.Now().UnixNano())
	detail, _ := ps("Get-NetAdapter -IncludeHidden | Format-List Name,ifIndex,InterfaceGuid,Status,InterfaceDescription; Get-NetIPAddress | Format-Table InterfaceAlias,InterfaceIndex,IPAddress,AddressState -AutoSize; Get-NetRoute -AddressFamily IPv4 | Format-Table InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop,RouteMetric -AutoSize")
	_ = os.WriteFile(filepath.Join(*outDir, "adapters-failed-"+stamp+".txt"), []byte(detail), 0o644)
}
