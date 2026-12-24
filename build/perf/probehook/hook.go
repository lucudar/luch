// Package probehook is linked only by the explicit Go overlay profile build.
package probehook

import (
	"encoding/json"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"runtime/trace"
	"sync"
	"time"
)

var mu sync.Mutex
var tracing bool
var file *os.File
var countsMu sync.Mutex
var counts = make(map[string]uint64)

// Count is diagnostic-only instrumentation for actual polling call counts.
func Count(name string) {
	countsMu.Lock()
	counts[name]++
	countsMu.Unlock()
}

func init() {
	d := os.Getenv("PERF_TRACE_DIR")
	if d == "" {
		return
	}
	runtime.MemProfileRate = 64 * 1024
	var err error
	file, err = os.Create(filepath.Join(d, "startup-go.trace"))
	if err == nil {
		tracing = trace.Start(file) == nil
	}
	http.HandleFunc("/perf/stopstartup", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if tracing {
			trace.Stop()
			file.Close()
			tracing = false
		}
		w.Write([]byte("stopped"))
	})
	http.HandleFunc("/perf/allocs", func(w http.ResponseWriter, r *http.Request) {
		// Allocation profiles lag by up to two GC cycles. Flush both snapshots equally.
		runtime.GC()
		runtime.GC()
		w.Header().Set("Content-Type", "application/octet-stream")
		_ = pprof.Lookup("allocs").WriteTo(w, 0)
	})
	http.HandleFunc("/perf/counts", func(w http.ResponseWriter, r *http.Request) {
		countsMu.Lock()
		defer countsMu.Unlock()
		_ = json.NewEncoder(w).Encode(counts)
	})
	go func() {
		if err := http.ListenAndServe("127.0.0.1:16069", nil); err != nil {
			log.Print(err)
		}
	}()
}

// Begin reports elapsed time for an instrumented synchronous startup stage.
func Begin(name string) func() {
	t := time.Now()
	return func() {
		b, _ := json.Marshal(map[string]any{"stage": name, "ms": float64(time.Since(t).Nanoseconds()) / 1e6})
		log.Printf("PERF_STAGE %s", b)
	}
}
