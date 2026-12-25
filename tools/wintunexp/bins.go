//go:build windows

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

// The real cores, same TUN config (no system routes, so the runner's network is not
// touched): process start -> adapter with its address, after the previous core's adapter
// went gap ms before. xray.exe is killed (as Luch does); luch-core gets "stop" (as Luch
// does) or is killed.
const coreCfg = `{"log":{"loglevel":"warning"},
 "inbounds":[{"tag":"luch-tun","protocol":"tun","settings":{"name":"LuchExp","MTU":1500,"gateway":["172.29.0.1/30"],"dns":["172.29.0.2"]}}],
 "outbounds":[{"tag":"direct","protocol":"freedom"}]}`

type coreProc struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan string
	mu     sync.Mutex
	marks  map[string]time.Duration
	t0     time.Time
	replyC chan string
}

func (p *coreProc) scan(r io.Reader, isReply bool) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		d := time.Since(p.t0)
		p.mu.Lock()
		for _, k := range []string{"Failed to find matching adapter", "Using existing driver", "Creating adapter", "started in", "Xray 26", "Failed to start", "failed"} {
			if strings.Contains(l, k) {
				if _, ok := p.marks[k]; !ok {
					p.marks[k] = d
				}
			}
		}
		p.mu.Unlock()
		if isReply && strings.HasPrefix(l, "{") {
			select {
			case p.replyC <- l:
			default:
			}
		}
	}
}

func startCore(kind, bin string) (*coreProc, error) {
	p := &coreProc{marks: map[string]time.Duration{}, replyC: make(chan string, 4)}
	if kind == "xray" {
		p.cmd = exec.Command(bin, "run", "-c", "stdin:")
	} else {
		p.cmd = exec.Command(bin, "run")
	}
	in, _ := p.cmd.StdinPipe()
	out, _ := p.cmd.StdoutPipe()
	errp, _ := p.cmd.StderrPipe()
	p.stdin = in
	p.t0 = time.Now()
	if err := p.cmd.Start(); err != nil {
		return nil, err
	}
	go p.scan(out, kind == "luch")
	go p.scan(errp, false)
	if kind == "xray" {
		io.WriteString(in, coreCfg)
		in.Close()
	} else {
		var cfg any
		_ = json.Unmarshal([]byte(coreCfg), &cfg)
		b, _ := json.Marshal(map[string]any{"id": 1, "op": "start", "config": cfg})
		in.Write(append(b, '\n'))
	}
	return p, nil
}

func adapterUp() bool {
	ifs, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, i := range ifs {
		if i.Name != "LuchExp" {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if strings.HasPrefix(a.String(), "172.29.0.1/") {
				return true
			}
		}
	}
	return false
}

func (p *coreProc) stop(kind string, kill bool) time.Duration {
	t := time.Now()
	if kill || kind == "xray" {
		_ = p.cmd.Process.Kill()
	} else {
		p.stdin.Write([]byte(`{"id":2,"op":"stop"}` + "\n"))
		done := make(chan struct{})
		go func() { p.cmd.Wait(); close(done) }()
		select {
		case <-done:
			return time.Since(t)
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
			<-done
			return time.Since(t)
		}
	}
	_ = p.cmd.Wait()
	return time.Since(t)
}

func binExperiment(xrayBin, luchBin string, rounds int) {
	type sc struct {
		kind, bin string
		kill      bool
		name      string
	}
	scs := []sc{{"xray", xrayBin, true, "xray.exe kill"}, {"luch", luchBin, false, "luch-core stop"}, {"luch", luchBin, true, "luch-core kill"}}
	res := map[string][]float64{}
	enc := json.NewEncoder(os.Stdout)
	// Each scenario runs its rounds back to back, so the adapter before each start was
	// removed the same way (round 0 follows the previous scenario: not counted).
	for _, gap := range []int{700, 1500} {
		for _, s := range scs {
			for r := 0; r <= rounds; r++ {
				p, err := startCore(s.kind, s.bin)
				if err != nil {
					fmt.Println("start:", err)
					continue
				}
				var up time.Duration = -1
				for t := time.Now(); time.Since(t) < 10*time.Second; time.Sleep(5 * time.Millisecond) {
					if adapterUp() {
						up = time.Since(p.t0)
						break
					}
				}
				time.Sleep(time.Second)
				down := p.stop(s.kind, s.kill)
				tg := time.Now()
				for adapterPresent() && time.Since(tg) < 5*time.Second {
					time.Sleep(10 * time.Millisecond)
				}
				gone := time.Since(tg)
				p.mu.Lock()
				marks := map[string]int64{}
				for k, v := range p.marks {
					marks[k] = v.Milliseconds()
				}
				p.mu.Unlock()
				enc.Encode(map[string]any{"bin": s.name, "gap": gap, "round": r, "adapter_up_ms": up.Milliseconds(), "stop_ms": down.Milliseconds(), "gone_after_stop_ms": gone.Milliseconds(), "marks": marks})
				if r > 0 {
					k := fmt.Sprintf("gap %4d ms  %-16s", gap, s.name)
					res[k] = append(res[k], float64(up.Milliseconds()))
				}
				time.Sleep(time.Duration(gap) * time.Millisecond)
			}
		}
	}
	keys := make([]string, 0, len(res))
	for k := range res {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("SUMMARY-BIN process start -> adapter up with its address, ms:")
	for _, k := range keys {
		v := append([]float64(nil), res[k]...)
		sort.Float64s(v)
		fmt.Printf("%s median %6.0f  all %v\n", k, v[len(v)/2], v)
	}
}

func adapterPresent() bool {
	ifs, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, i := range ifs {
		if i.Name == "LuchExp" {
			return true
		}
	}
	return false
}
