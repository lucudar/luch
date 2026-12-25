// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Modified by Luch from Xray-core cb0b20e proxy/tun/udp_fullcone.go. Upstream binds a UDP
// flow to the source alone: a packet from a reused source port to a new destination joins
// the first destination's flow and is never routed again, so it inherits that flow's
// outbound (direct, block, DNS) and can leave outside the VPN. Here, when a route function
// is set (SetUDPRoute, luch-core), a packet to a new destination joins an existing flow of
// the same source only if routing sends that destination the same way (same outbound, same
// routing generation); otherwise it opens a flow of its own, routed on its own. Within one
// route the flow stays shared, so full-cone NAT holds: one outbound session (one external
// port) for every destination of a local port, and replies from addresses the program has
// not written to yet still come back. Without a route function: upstream behaviour.

package tun

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// sub-handler specifically for udp connections under main handler
type udpConnectionHandler struct {
	sync.RWMutex

	udpConns map[flowKey]*udpEntry
	// bySrc: the flows of each local source (several only when routes differ)
	bySrc map[net.Destination][]*udpConn
	// closed is set by closeAll; a packet that arrives after it opens no flow
	closed bool

	handleConnection func(conn net.Conn, dest net.Destination)
	writePacket      func(data []byte, src net.Destination, dst net.Destination) error
}

func newUdpConnectionHandler(handleConnection func(conn net.Conn, dest net.Destination), writePacket func(data []byte, src net.Destination, dst net.Destination) error) *udpConnectionHandler {
	handler := &udpConnectionHandler{
		udpConns:         make(map[flowKey]*udpEntry),
		bySrc:            make(map[net.Destination][]*udpConn),
		handleConnection: handleConnection,
		writePacket:      writePacket,
	}

	return handler
}

// flowKey is one UDP flow: the local source and the destination it was routed for (Luch).
type flowKey struct{ src, dst net.Destination }

// udpEntry: the flow carrying one source/destination pair, and the routing generation the
// pair was last routed in (Luch). routed=false: no route function (upstream behaviour).
type udpEntry struct {
	conn   *udpConn
	gen    uint64
	routed bool
}

// HandlePacket handles UDP packets coming from tun, to forward to the dispatcher.
// Full-cone within one route: see the note at the top of the file (Luch).
//
// The route function is called with no lock of the handler held: it reads the live
// routing (luch-core: the session), and the session's Close/Apply/Renew close flows,
// which takes this lock; routing under the lock would deadlock with them. After a
// change of rules (a new generation) a destination already carried by a flow is routed
// again on its next packet: if it now goes another way, it leaves that flow and opens
// (or joins) a flow of the new route, so a destination that became "through the VPN" or
// "block" never keeps going out the old way.
func (u *udpConnectionHandler) HandlePacket(src net.Destination, dst net.Destination, data *buf.Buffer) {
	data.UDP = &dst
	key := flowKey{src: src, dst: dst}

	u.RLock()
	e, found := u.udpConns[key]
	if found && (!e.routed || e.gen == udpGeneration.Load()) {
		conn := e.conn
		if !conn.queue.push(data) {
			errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " original ", conn.dst.NetAddr(), " > queue full")
			udpDrops.Add(1)
			data.Release()
		}
		u.RUnlock()
		return
	}
	u.RUnlock()

	// Route first, without the lock; the flows may change meanwhile, so look again after.
	route, gen, routed := udpRouteOf(src, dst)

	u.Lock()
	defer u.Unlock()

	if u.closed {
		data.Release()
		return
	}
	e, found = u.udpConns[key]
	if found && e.routed && e.gen != gen {
		if e.conn.route == route {
			e.gen = gen // the same way under the new rules: keep the flow
		} else {
			// Another way now: this destination leaves the old flow (which keeps its other
			// destinations, if any; the dispatcher closes a flow whose own route changed).
			u.dropKey(e.conn, key)
			found = false
			udpRerouted.Add(1)
		}
	}
	var conn *udpConn
	if found {
		conn = e.conn
	} else {
		for _, c := range u.bySrc[src] {
			if !routed || (c.route == route && c.gen == gen) {
				conn = c
				break
			}
		}
		if conn != nil {
			conn.keys = append(conn.keys, key)
		} else {
			conn = &udpConn{handler: u, queue: newPacketQueue(udpQueueLimit), src: src, dst: dst, route: route, gen: gen, keys: []flowKey{key}}
			u.bySrc[src] = append(u.bySrc[src], conn)
			udpFlows.Add(1)
			go u.handleConnection(conn, dst)
		}
		u.udpConns[key] = &udpEntry{conn: conn, gen: gen, routed: routed}
	}

	// queue the packet for the reader of the connection, or discard it
	if !conn.queue.push(data) {
		errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " original ", conn.dst.NetAddr(), " > queue full 2")
		udpDrops.Add(1)
		data.Release()
	}
}

// dropKey takes key off conn (lock held).
func (u *udpConnectionHandler) dropKey(conn *udpConn, key flowKey) {
	delete(u.udpConns, key)
	for i, k := range conn.keys {
		if k == key {
			conn.keys = append(conn.keys[:i:i], conn.keys[i+1:]...)
			break
		}
	}
}

// closeAll ends every UDP flow and takes no new ones: the readers get EOF, so the dispatch of each flow
// returns and lets go of its outbound. Called when the stack closes; without it an inbound's UDP flows,
// and whatever carries them, outlive the instance.
func (u *udpConnectionHandler) closeAll() {
	u.Lock()
	u.closed = true
	conns := make([]*udpConn, 0, len(u.udpConns))
	for _, list := range u.bySrc {
		conns = append(conns, list...)
	}
	u.udpConns = make(map[flowKey]*udpEntry)
	u.bySrc = make(map[net.Destination][]*udpConn)
	u.Unlock()
	for _, c := range conns {
		c.queue.close()
	}
	udpFlows.Add(-int64(len(conns)))
}

func (u *udpConnectionHandler) connectionFinished(conn *udpConn) {
	u.Lock()
	// Close runs twice per flow; a newer conn may already own a key.
	for _, key := range conn.keys {
		if e := u.udpConns[key]; e != nil && e.conn == conn {
			delete(u.udpConns, key)
		}
	}
	list := u.bySrc[conn.src]
	for i, c := range list {
		if c == conn {
			list = append(list[:i:i], list[i+1:]...)
			conn.queue.close()
			udpFlows.Add(-1)
			break
		}
	}
	if len(list) == 0 {
		delete(u.bySrc, conn.src)
	} else {
		u.bySrc[conn.src] = list
	}
	u.Unlock()
}

// udp connection abstraction
type udpConn struct {
	handler *udpConnectionHandler

	queue *packetQueue
	src   net.Destination
	dst   net.Destination
	// route and gen: where routing sent this flow when it opened (Luch, see SetUDPRoute)
	route string
	gen   uint64
	// keys: the destinations whose packets this flow carries
	keys []flowKey
}

func (c *udpConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b, ok := c.queue.pop()
	if !ok {
		return nil, io.EOF
	}
	return buf.MultiBuffer{b}, nil
}

// Read packets from the connection
func (c *udpConn) Read(p []byte) (int, error) {
	b, ok := c.queue.pop()
	if !ok {
		return 0, io.EOF
	}
	defer b.Release()
	n := copy(p, b.Bytes())
	if n != int(b.Len()) {
		return 0, io.ErrShortBuffer
	}
	return n, nil
}

func (c *udpConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for i, b := range mb {
		dst := c.dst
		if b.UDP != nil {
			if b.UDP.Address.Family().IsDomain() {
				errors.LogError(context.Background(), "impossible domain packet ", b.UDP, " reply via original target ", dst)
			} else {
				dst = *b.UDP
			}
		}
		err := c.handler.writePacket(b.Bytes(), dst, c.src)
		if err != nil {
			buf.ReleaseMulti(mb[i:])
			return err
		}
		b.Release()
	}
	return nil
}

// Write returning packets back
func (c *udpConn) Write(p []byte) (int, error) {
	// sending packets back mean sending payload with source/destination reversed
	err := c.handler.writePacket(p, c.dst, c.src)
	if err != nil {
		return 0, err
	}

	return len(p), nil
}

func (c *udpConn) Close() error {
	c.handler.connectionFinished(c)

	return nil
}

func (c *udpConn) LocalAddr() net.Addr {
	return c.dst.RawNetAddr()
}

func (c *udpConn) RemoteAddr() net.Addr {
	return c.src.RawNetAddr()
}

func (c *udpConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *udpConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *udpConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// udpQueueLimit bounds the packets waiting for one UDP flow; more are dropped.
const udpQueueLimit = 1024

// packetQueue holds the packets waiting for one UDP flow. Unlike a buffered
// channel of the same bound it only allocates for packets actually queued, so
// the many idle flows kept until the idle timeout cost next to nothing.
type packetQueue struct {
	mu     sync.Mutex
	items  []*buf.Buffer
	limit  int
	notify chan struct{}
	closed bool
}

func newPacketQueue(limit int) *packetQueue {
	return &packetQueue{limit: limit, notify: make(chan struct{}, 1)}
}

// push queues b and reports whether it was accepted.
func (q *packetQueue) push(b *buf.Buffer) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || len(q.items) >= q.limit {
		return false
	}
	q.items = append(q.items, b)
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

// pop blocks until a packet is queued or the queue is closed and drained.
func (q *packetQueue) pop() (*buf.Buffer, bool) {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			b := q.items[0]
			q.items[0] = nil
			q.items = q.items[1:]
			if len(q.items) == 0 {
				q.items = nil
			}
			q.mu.Unlock()
			return b, true
		}
		if q.closed {
			q.mu.Unlock()
			return nil, false
		}
		q.mu.Unlock()
		<-q.notify
	}
}

func (q *packetQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		close(q.notify)
	}
}
