package core

import (
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
)

// Stats reads Xray traffic counters over its gRPC API (StatsService). The two messages are
// encoded by hand with protowire, so we do not pull all of xray-core in as a dependency.
type Stats struct {
	conn *grpc.ClientConn
}

// DialStats connects to the API inbound on 127.0.0.1:port.
func DialStats(port int) (*Stats, error) {
	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", port),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodecV2(rawCodec{})))
	if err != nil {
		return nil, err
	}
	return &Stats{conn: conn}, nil
}

func (s *Stats) Close() error { return s.conn.Close() }

// Query returns counters whose name contains pattern (e.g. "outbound>>>").
func (s *Stats) Query(ctx context.Context, pattern string) (map[string]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var req []byte
	req = protowire.AppendTag(req, 1, protowire.BytesType)
	req = protowire.AppendString(req, pattern)
	var resp []byte
	if err := s.conn.Invoke(ctx, "/xray.app.stats.command.StatsService/QueryStats", &req, &resp); err != nil {
		return nil, err
	}
	return parseQueryStats(resp)
}

// Traffic sums uplink and downlink of the outbound that goes to the server ("luch-proxy"
// from xrayconf, "proxy" in older configs). Detours such as the fragment dialer carry the
// same bytes again and are not added.
func (s *Stats) Traffic(ctx context.Context) (up, down int64, err error) {
	m, err := s.Query(ctx, "outbound>>>")
	if err != nil {
		return 0, 0, err
	}
	up, down = SumProxyTraffic(m)
	return up, down, nil
}

// SumProxyTraffic adds up counters named outbound>>>TAG>>>traffic>>>uplink|downlink.
func SumProxyTraffic(m map[string]int64) (up, down int64) {
	for name, v := range m {
		parts := strings.Split(name, ">>>")
		if len(parts) != 4 || parts[0] != "outbound" {
			continue
		}
		tag := strings.ToLower(parts[1])
		if tag != "proxy" && tag != "luch-proxy" {
			continue
		}
		switch parts[3] {
		case "uplink":
			up += v
		case "downlink":
			down += v
		}
	}
	return
}

func parseQueryStats(b []byte) (map[string]int64, error) {
	out := map[string]int64{}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			stat, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return nil, protowire.ParseError(n)
			}
			b = b[n:]
			name, val, err := parseStat(stat)
			if err != nil {
				return nil, err
			}
			out[name] = val
			continue
		}
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
	}
	return out, nil
}

func parseStat(b []byte) (string, int64, error) {
	var name string
	var val int64
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", 0, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, n := protowire.ConsumeString(b)
			if n < 0 {
				return "", 0, protowire.ParseError(n)
			}
			name, b = s, b[n:]
		case num == 2 && typ == protowire.VarintType:
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return "", 0, protowire.ParseError(n)
			}
			val, b = int64(v), b[n:]
		default:
			n := protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return "", 0, protowire.ParseError(n)
			}
			b = b[n:]
		}
	}
	return name, val, nil
}

// rawCodec passes already-encoded protobuf bytes through gRPC.
type rawCodec struct{}

func (rawCodec) Name() string { return "proto" }

func (rawCodec) Marshal(v any) (mem.BufferSlice, error) {
	b := *(v.(*[]byte))
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}

func (rawCodec) Unmarshal(data mem.BufferSlice, v any) error {
	p := v.(*[]byte)
	*p = data.Materialize()
	return nil
}
