// Command luch-core is Luch's own core: one process on the Xray-core library (MPL-2.0)
// that holds the TUN adapter, DNS and inbounds for the whole VPN session and applies
// server and route changes in place (package session). Protocols and TLS are Xray's own,
// unchanged, so the traffic looks the same as with xray.exe.
//
//	luch-core version          prints "luch-core <v> (Xray <v>)"
//	luch-core test             validates the JSON config on stdin (like xray run -test)
//	luch-core run              control mode, see below
//
// Control mode: stdin carries one JSON request per line, stdout one JSON reply per line
// and nothing else (Xray's own output and our log go to stderr). Requests:
//
//	{"id":1,"op":"start","config":{...},"assetDir":"..."}  start the instance (once)
//	{"id":2,"op":"apply","config":{...},"assetDir":"..."}  change it in place
//	{"id":3,"op":"renew"}   new generation of connections (network changed, woke up)
//	{"id":4,"op":"stats"}   counters: failed flows by stage, TUN errors, UDP drops, buffers
//	{"id":5,"op":"stop"}                                   stop and exit
//
// Replies: {"id":N,"ok":true,...} or {"id":N,"ok":false,"error":"...","restart":true}
// (restart: the change needs a new process; nothing was changed). The config never
// touches the disk. When stdin closes (Luch exited), luch-core stops.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"runtime/debug"
	"time"

	"github.com/xtls/xray-core/core"

	"luchcore/session"
)

// Version of luch-core itself; set by the build (-ldflags -X main.Version=...).
var Version = "0.1.0-dev"

func main() {
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "version", "-version", "--version":
		fmt.Printf("luch-core %s (Xray %s)\n", Version, core.Version())
	case "test":
		cfg, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
		if err == nil {
			_, err = session.Build(cfg, os.Getenv("XRAY_LOCATION_ASSET"))
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(23)
		}
		fmt.Println("Configuration OK.")
	case "run":
		os.Exit(run(os.Stdin, os.Stdout))
	default:
		fmt.Fprintln(os.Stderr, "usage: luch-core version|test|run")
		os.Exit(2)
	}
}

type request struct {
	ID       int64           `json:"id"`
	Op       string          `json:"op"`
	Config   json.RawMessage `json:"config,omitempty"`
	AssetDir string          `json:"assetDir,omitempty"`
}

type reply struct {
	ID       int64             `json:"id"`
	Stats    *session.Snapshot `json:"stats,omitempty"`
	OK       bool              `json:"ok"`
	Error    string            `json:"error,omitempty"`
	Restart  bool              `json:"restart,omitempty"`
	Ms       float64           `json:"ms"`
	Replaced []string          `json:"replaced,omitempty"`
	Removed  []string          `json:"removed,omitempty"`
	PID      int               `json:"pid,omitempty"`
}

func run(in io.Reader, ctl *os.File) int {
	// Only replies go to the control stream; everything that prints to stdout later
	// (Xray's log writers are created after this) goes to stderr.
	os.Stdout = os.Stderr
	log.SetOutput(os.Stderr)
	log.SetFlags(0)
	enc := json.NewEncoder(ctl)
	send := func(r reply) {
		if err := enc.Encode(r); err != nil {
			log.Printf("luch-core: control stream closed: %v", err)
			os.Exit(1)
		}
	}
	var s *session.Session
	defer func() {
		if s != nil {
			_ = s.Close()
		}
	}()
	rd := bufio.NewReaderSize(in, 1<<20)
	for {
		line, err := rd.ReadBytes('\n')
		if len(line) > 0 {
			var req request
			if e := json.Unmarshal(line, &req); e != nil {
				send(reply{Error: "запрос не читается: " + e.Error()})
				continue
			}
			t0 := time.Now()
			r := reply{ID: req.ID}
			switch req.Op {
			case "start":
				if s != nil {
					r.Error = "уже запущено"
					break
				}
				var e error
				s, e = session.Start(req.Config, req.AssetDir)
				if e != nil {
					r.Error = e.Error()
					s = nil
					break
				}
				r.OK, r.PID = true, os.Getpid()
				log.Printf("luch-core: started in %d ms", time.Since(t0).Milliseconds())
				// The first config's garbage (geo databases) is not needed any more.
				go debug.FreeOSMemory()
			case "apply":
				if s == nil {
					r.Error = "ещё не запущено"
					break
				}
				res, e := s.Apply(req.Config, req.AssetDir)
				var rs *session.ErrRestart
				switch {
				case errors.As(e, &rs):
					r.Error, r.Restart = e.Error(), true
					log.Printf("luch-core: change needs a restart: %s", rs.Reason)
				case e != nil:
					r.Error = e.Error()
					log.Printf("luch-core: change refused, the running config stays: %v", e)
				default:
					r.OK, r.Replaced, r.Removed = true, res.Replaced, res.Removed
					log.Printf("luch-core: applied in place in %d ms (replaced %v, removed %v)", time.Since(t0).Milliseconds(), res.Replaced, res.Removed)
					go debug.FreeOSMemory()
				}
			case "renew":
				if s == nil {
					r.Error = "ещё не запущено"
					break
				}
				res, e := s.Renew()
				if e != nil {
					r.Error = e.Error()
					break
				}
				r.OK, r.Replaced = true, res.Replaced
				log.Printf("luch-core: new generation of connections in %d ms (outbounds renewed: %v); TUN, DNS and filters kept", time.Since(t0).Milliseconds(), res.Replaced)
			case "stats":
				st := session.Stats()
				r.OK, r.Stats = true, &st
			case "ping":
				r.OK = true
			case "stop":
				if exitOnStop {
					// Windows: leave the TUN adapter, its routes and Xray's WFP session to
					// the process exit (as with xray.exe, which Luch kills). Closed by
					// Wintun here, the next adapter took ~1.4 s longer to create when it
					// came within ~2 s (wintunexp, runs 51825575231 and 51826229633: start
					// to adapter up, back to back, 0.7 s apart: after "stop" 1425 ms, after
					// a kill 242 ms, xray.exe 245 ms); that is every restart of the core and
					// every quick «Отключить» -> «Подключить».
					r.OK = true
					r.Ms = float64(time.Since(t0).Microseconds()) / 1000
					send(r)
					os.Exit(0)
				}
				if s != nil {
					_ = s.Close()
					s = nil
				}
				r.OK = true
				r.Ms = float64(time.Since(t0).Microseconds()) / 1000
				send(r)
				return 0
			default:
				r.Error = "неизвестная команда " + req.Op
			}
			r.Ms = float64(time.Since(t0).Microseconds()) / 1000
			send(r)
		}
		if err != nil {
			if err != io.EOF {
				log.Printf("luch-core: control stream: %v", err)
			}
			return 0
		}
	}
}
