package prober

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"luch/internal/model"
)

// socks5 is a minimal SOCKS5 server (username/password, CONNECT) that dials target for every
// request, whatever address the client asked for.
func socks5(t *testing.T, target string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 512)
				if _, err := io.ReadFull(c, b[:2]); err != nil {
					return
				}
				io.ReadFull(c, b[:b[1]])
				c.Write([]byte{5, 2})
				io.ReadFull(c, b[:2]) // ver, ulen
				io.ReadFull(c, b[:b[1]])
				io.ReadFull(c, b[:1])
				io.ReadFull(c, b[:b[0]])
				c.Write([]byte{1, 0})
				io.ReadFull(c, b[:4]) // ver cmd rsv atyp
				switch b[3] {
				case 1:
					io.ReadFull(c, b[:6])
				case 3:
					io.ReadFull(c, b[:1])
					io.ReadFull(c, b[:int(b[0])+2])
				case 4:
					io.ReadFull(c, b[:18])
				}
				s, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer s.Close()
				reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(reply[8:], 1)
				c.Write(reply)
				go io.Copy(s, c)
				io.Copy(c, s)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// A short answer that still counts as "works" must be counted whole: the last chunk often
// comes together with io.EOF. With separate data and error channels select could take the
// error first and lose the chunk (Bytes too small, Complete false on a healthy server); the
// window is too narrow to hit on demand, so this guards the single ordered channel.
func TestProbeViaCountsLastChunkBeforeEOF(t *testing.T) {
	const size = 1000
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Write(make([]byte, size))
	}))
	defer srv.Close()
	addr := socks5(t, srv.Listener.Addr().String())
	o := Options{URL: "http://203.0.113.9/x", Bytes: 128 << 10, MinBytes: 500, Timeout: 5 * time.Second, StallTimeout: 2 * time.Second}
	for i := 0; i < 150; i++ {
		r := ProbeVia(context.Background(), o, addr, "u", "p", model.Server{})
		if r.Err != nil || r.Bytes != size || !r.Complete {
			t.Fatalf("run %d: bytes=%d complete=%v err=%v", i, r.Bytes, r.Complete, r.Err)
		}
	}
	// Exactly the requested size completes too.
	o.Bytes, o.MinBytes = size, size
	for i := 0; i < 50; i++ {
		r := ProbeVia(context.Background(), o, addr, "u", "p", model.Server{})
		if r.Bytes != size || !r.Complete {
			t.Fatalf("exact run %d: bytes=%d complete=%v err=%v", i, r.Bytes, r.Complete, r.Err)
		}
	}
}
