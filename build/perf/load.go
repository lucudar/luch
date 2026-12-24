//go:build ignore

// Sequential keep-alive download, minimum 500 decimal MB; output goes to stdout.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

func main() {
	proxy := flag.String("proxy", "", "local HTTP proxy")
	seconds := flag.Float64("seconds", 0, "minimum wall seconds")
	min := flag.Int64("bytes", 500000000, "minimum bytes")
	flag.Parse()
	u, err := url.Parse(*proxy)
	if err != nil || u.Host == "" {
		fmt.Fprintln(os.Stderr, "set -proxy http://127.0.0.1:PORT")
		os.Exit(1)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u), DisableCompression: true}
	c := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	start := time.Now()
	var bytes, requests int64
	for bytes < *min || time.Since(start).Seconds() < *seconds {
		r, err := c.Get("http://203.0.113.80/blob?bytes=4194304")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		n, err := io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if err != nil || r.StatusCode != 200 || n != 4194304 {
			fmt.Fprintf(os.Stderr, "invalid transfer: bytes=%d status=%d err=%v\n", n, r.StatusCode, err)
			os.Exit(1)
		}
		bytes += n
		requests++
	}
	s := time.Since(start).Seconds()
	json.NewEncoder(os.Stdout).Encode(map[string]any{"bytes": bytes, "seconds": s, "MB_per_second": float64(bytes) / s / 1e6, "requests": requests})
}
