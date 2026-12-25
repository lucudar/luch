// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Luch addition to Xray-core app/dispatcher (new file), used by default.go.

package dispatcher

import (
	"context"
	"io"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
)

// Flow is one connection (TCP, or a UDP flow) while an outbound handler carries it.
type Flow struct {
	// Tag of the outbound handler the rules chose for it.
	Tag string
	// route: a copy of what routing saw when the flow was dispatched (inbound, target,
	// sniffed domain, protocol), detached from the live session objects, so it can be routed
	// again later from another goroutine without racing with the proxies.
	route  context.Context
	cancel context.CancelFunc
	reader buf.Reader // the link as dispatched (the handler may wrap it later)
	writer buf.Writer
	conn   io.Closer // the program's connection on the inbound side, when the inbound gives it
	once   sync.Once
}

// RoutingContext: the flow as routing saw it (wrap with router/session.AsRoutingContext).
func (f *Flow) RoutingContext() context.Context { return f.route }

// Close aborts the flow in both directions: the handler's context is cancelled (which also
// ends a direct splice copy that bypasses the link), its copy loops end, and the inbound
// side closes the program's connection.
func (f *Flow) Close() {
	f.once.Do(func() {
		f.cancel()
		common.Interrupt(f.reader)
		common.Interrupt(f.writer)
		if f.conn != nil {
			// A copy blocked reading the program's connection (an inbound handing its
			// connection over, splice) wakes only when that connection closes.
			_ = f.conn.Close()
		}
	})
}

var (
	flowsMu sync.Mutex
	flows   = map[*Flow]struct{}{}
)

// LiveFlows: the flows carried right now.
func LiveFlows() []*Flow {
	flowsMu.Lock()
	defer flowsMu.Unlock()
	out := make([]*Flow, 0, len(flows))
	for f := range flows {
		out = append(out, f)
	}
	return out
}

// trackFlow registers a routed flow and returns the context the handler gets (Close
// cancels it) and the func that unregisters the flow when the handler is done with it.
func trackFlow(ctx context.Context, link *buf.Link, tag string) (context.Context, func()) {
	hctx, cancel := context.WithCancel(ctx)
	f := &Flow{Tag: tag, route: routingSnapshot(ctx), cancel: cancel, reader: link.Reader, writer: link.Writer}
	if in := session.InboundFromContext(ctx); in != nil && in.Conn != nil {
		f.conn = in.Conn
	}
	flowsMu.Lock()
	flows[f] = struct{}{}
	flowsMu.Unlock()
	return hctx, func() {
		flowsMu.Lock()
		delete(flows, f)
		flowsMu.Unlock()
		cancel()
	}
}

func routingSnapshot(ctx context.Context) context.Context {
	c := context.Background()
	if in := session.InboundFromContext(ctx); in != nil {
		cp := session.Inbound{Source: in.Source, Local: in.Local, Gateway: in.Gateway, Tag: in.Tag, Name: in.Name, User: in.User, VlessRoute: in.VlessRoute}
		c = session.ContextWithInbound(c, &cp)
	}
	if obs := session.OutboundsFromContext(ctx); len(obs) > 0 {
		last := obs[len(obs)-1]
		cp := session.Outbound{OriginalTarget: last.OriginalTarget, Target: last.Target, RouteTarget: last.RouteTarget, Gateway: last.Gateway, Tag: last.Tag, Name: last.Name}
		c = session.ContextWithOutbounds(c, []*session.Outbound{&cp})
	}
	if ct := session.ContentFromContext(ctx); ct != nil {
		cp := session.Content{Protocol: ct.Protocol, SniffingRequest: ct.SniffingRequest, SkipDNSResolve: ct.SkipDNSResolve}
		if len(ct.Attributes) > 0 {
			cp.Attributes = make(map[string]string, len(ct.Attributes))
			for k, v := range ct.Attributes {
				cp.Attributes[k] = v
			}
		}
		c = session.ContextWithContent(c, &cp)
	}
	return c
}
