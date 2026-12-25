package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

// cmpSample is append-only evidence. Slot distinguishes an xray/xray validation
// from a real xray/luch comparison; Engine is requested, ProcessNames is observed.
type cmpSample struct {
	Time         time.Time          `json:"time"`
	Step         string             `json:"step"`
	Slot         int                `json:"slot"`
	Engine       string             `json:"engine"`
	Round        int                `json:"round"`
	KillSwitch   bool               `json:"kill_switch"`
	Operation    string             `json:"operation"`
	Values       map[string]float64 `json:"values"`
	PIDs         []uint32           `json:"pids,omitempty"`
	ProcessNames []string           `json:"process_names,omitempty"`
	Before       *cmpIdentity       `json:"before,omitempty"`
	After        *cmpIdentity       `json:"after,omitempty"`
	Error        string             `json:"error,omitempty"`
}

type cmpIdentity struct {
	IfIndex int      `json:"if_index"`
	LUID    uint64   `json:"luid"`
	PIDs    []uint32 `json:"pids"`
}

func cmpQuantile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return math.NaN()
	}
	a := append([]float64(nil), v...)
	sort.Float64s(a)
	x := p * float64(len(a)-1)
	lo, hi := int(math.Floor(x)), int(math.Ceil(x))
	return a[lo] + (a[hi]-a[lo])*(x-float64(lo))
}

// cmpRead tolerates only a torn final write, not corrupt evidence in the middle.
func cmpRead(r io.Reader) ([]cmpSample, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 2<<20)
	var rows []cmpSample
	var pending error
	for sc.Scan() {
		if pending != nil {
			return nil, pending
		}
		var row cmpSample
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			pending = err
			continue
		}
		rows = append(rows, row)
	}
	return rows, sc.Err()
}

func cmpSummary(input, output string) error {
	f, err := os.Open(input)
	if err != nil {
		return err
	}
	rows, err := cmpRead(f)
	f.Close()
	if err != nil {
		return err
	}
	groups := map[string][]float64{}
	for _, row := range rows {
		for metric, v := range row.Values {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				continue
			}
			k := fmt.Sprintf("%s/ks=%v/%s/%s/slot%d:%s", row.Step, row.KillSwitch, row.Operation, metric, row.Slot, row.Engine)
			groups[k] = append(groups[k], v)
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintln(&b, "Metric / slot:requested-engine | median | p90 | min | max | n")
	for _, k := range keys {
		v := groups[k]
		fmt.Fprintf(&b, "%s | %.3f | %.3f | %.3f | %.3f | %d\n", k, cmpQuantile(v, .5), cmpQuantile(v, .9), cmpQuantile(v, 0), cmpQuantile(v, 1), len(v))
	}
	fmt.Fprintln(&b, "\nRequested engine is NOT proof of implementation: inspect process_names/PIDs.")
	fmt.Fprintln(&b, "Safety covers status-on TUN probes and controlled IPv4 UDP physical-egress canaries, not all packets/protocols/interfaces.")
	fmt.Fprintln(&b, "Adapter identity equality does not prove no recreation: Windows may reuse an index/LUID.")
	fmt.Fprintln(&b, "CPU percent is percent of ONE logical CPU; resource samples exclude fixture servers.")
	return os.WriteFile(output, []byte(b.String()), 0o644)
}
