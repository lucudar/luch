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

// WinDivert timestamps and QueryPerformanceCounter share one clock. Classify
// by packet capture time, not by when a receiver goroutine drains its queue.
type cmpCanary struct {
	QPC      int64 `json:"qpc"`
	Protocol byte  `json:"protocol"`
}

func cmpCanaryWindow(samples []cmpCanary, start, end int64) (tcp, udp int64) {
	for _, sample := range samples {
		if sample.QPC < start || sample.QPC >= end {
			continue
		}
		switch sample.Protocol {
		case 6:
			tcp++
		case 17:
			udp++
		}
	}
	return
}

func cmpMillisecondQPC(qpc, frequency int64, wall time.Time) int64 {
	return qpc - int64(wall.Nanosecond()%int(time.Millisecond))*frequency/int64(time.Second)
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

// Xray's common/errors package also emits deprecation warnings, and "Failed to
// find matching adapter name" is normal before first adapter creation. Neither
// is an error-level log line.
func cmpEngineError(line string) bool {
	l := strings.ToLower(line)
	for _, marker := range []string{"[error]", "[fatal]", "level=error", "level=fatal", "ошибка:", "fatal error:", "panic:"} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	compact := strings.ReplaceAll(l, " ", "")
	return strings.Contains(compact, `"level":"error"`) || strings.Contains(compact, `"level":"fatal"`)
}

func cmpTunDisappeared(err error) bool {
	return err != nil && strings.Contains(err.Error(), "адаптер TUN пропал во время проверки")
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
	if err := os.WriteFile(output, []byte(b.String()), 0o644); err != nil {
		return err
	}
	return os.WriteFile(strings.TrimSuffix(output, "-summary.txt")+"-operations.txt", []byte(cmpOutcomeTable(rows)), 0o644)
}

func cmpOutcomeTable(rows []cmpSample) string {
	type outcomes struct {
		n, failed, lost, pidChanged, adapterChanged int
		timings                                     []float64
	}
	groups := map[string]*outcomes{}
	for _, r := range rows {
		if r.Before == nil {
			continue
		}
		class := r.Operation
		switch class {
		case "switch_A_B", "switch_B_A", "endurance_switch":
			class = "server_switch"
		}
		k := fmt.Sprintf("slot%d:%s/ks=%v/%s", r.Slot, r.Engine, r.KillSwitch, class)
		g := groups[k]
		if g == nil {
			g = &outcomes{}
			groups[k] = g
		}
		g.n++
		if r.Error != "" || r.Values["failures"] > 0 {
			g.failed++
		}
		if r.Values["tun_probe_disappeared"] > 0 || cmpTunDisappeared(fmt.Errorf("%s", r.Error)) {
			g.lost++
		}
		if r.Values["process_changed"] > 0 {
			g.pidChanged++
		}
		if r.Values["adapter_identity_changed"] > 0 {
			g.adapterChanged++
		}
		if v, ok := r.Values["on_ms"]; ok {
			g.timings = append(g.timings, v)
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintln(&b, "slot:requested/KS/operation | attempts | failures | TUN_probe_disappeared | PID_changed | adapter_identity_changed | on_median_ms | on_p90_ms")
	for _, k := range keys {
		g := groups[k]
		fmt.Fprintf(&b, "%s | %d | %d | %d | %d | %d | %.3f | %.3f\n", k, g.n, g.failed, g.lost, g.pidChanged, g.adapterChanged, cmpQuantile(g.timings, .5), cmpQuantile(g.timings, .9))
	}
	fmt.Fprintln(&b, "TUN_probe_disappeared is the app's adapter-by-name + expected-address predicate, not proof of physical object deletion.")
	fmt.Fprintln(&b, "See corecmp-adapters.jsonl for native interface/address/PID transitions sampled every 50ms before error cleanup.")
	fmt.Fprintln(&b, "Recovery connects are explicit additional operations; a failed measured attempt is never retried or removed.")
	return b.String()
}
