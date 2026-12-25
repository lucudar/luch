package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

// cmpRecover repairs only a torn final record before appending to a resumed run.
// Never silently discard a complete corrupt line or corruption in the middle.
func cmpRecover(path string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || len(b) == 0 {
		return err
	}
	if b[len(b)-1] != '\n' {
		start := bytes.LastIndexByte(b, '\n') + 1
		var sample cmpSample
		if json.Unmarshal(b[start:], &sample) != nil {
			b = b[:start]
		} else {
			b = append(b, '\n')
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return err
		}
	}
	for _, line := range bytes.Split(bytes.TrimSuffix(b, []byte{'\n'}), []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var sample cmpSample
		if err := json.Unmarshal(line, &sample); err != nil {
			return fmt.Errorf("corrupt measurement evidence: %w", err)
		}
	}
	return nil
}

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

// cmpRead is strict, including the final record. cmpRecover is the only place
// allowed to repair a torn final write before a resumed run appends evidence.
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
	if err := sc.Err(); err != nil {
		return rows, err
	}
	return rows, pending
}

// A duration checkpoint is not a completion record if an operation, safety
// check or other harness precondition failed. Resume must retry that block.
func cmpBlockComplete(elapsed, target time.Duration, failed bool) bool {
	return elapsed >= target && !failed
}

func cmpResume(rows []cmpSample, slot, block int) (elapsed time.Duration, complete bool) {
	for _, r := range rows {
		if r.Slot != slot || r.Round != block {
			continue
		}
		if r.Operation == "block_interrupted" {
			// A failed operation/safety check is not a successful elapsed-time
			// checkpoint. Retry this block in full, including its scheduled changes.
			elapsed, complete = 0, false
			continue
		}
		if v := time.Duration(r.Values["elapsed_seconds"] * float64(time.Second)); v > elapsed {
			elapsed = v
		}
		if r.Operation == "block_complete" {
			complete = true
		}
	}
	return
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
