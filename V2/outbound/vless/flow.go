// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

package vless

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
)

// flow is one VLESS stream over a secured connection. It replaces what Xray's outbound handler does around its pipes
// and goroutines (Process): the request header goes out with the first write, the response header is read before the
// first data, Vision pads and switches, and none of it needs a goroutine of its own.
//
// Adapted from Xray-core proxy/vless/outbound/outbound.go Process (MPL-2.0).

// firstWriteWait is how long a read that comes first waits for the application's first write before the request goes
// out empty (Xray waits 500 ms for the same reason: the header should travel with the data, and a server that speaks
// first, like SSH or SMTP, is answered only after the request is out).
const firstWriteWait = 500 * time.Millisecond

type flow struct {
	net.Conn // the secured connection; Read, Write, Close and CloseWrite below go through it

	node   *node
	socket net.Conn // the TCP connection under Conn (Vision copies straight to and from it)
	ctx    context.Context
	req    *protocol.RequestHeader
	addons *encoding.Addons
	vis    *vision // nil without a flow

	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
	started   chan struct{} // closed once the request header is out

	wmu       sync.Mutex // serialises writes; held while the header goes out
	isStarted bool
	vw        buf.Writer // Vision's writer, over the secured connection
	upFast    net.Conn   // set once the uplink needs no Vision framing any more: where bytes go from then on

	rmu      sync.Mutex // serialises reads
	hdrRead  bool
	vr       buf.Reader // Vision's reader
	pend     buf.MultiBuffer
	rderr    error    // an error that came with data
	downRaw  bool     // the downlink has switched to the socket
	downFast net.Conn // set once the downlink needs no Vision framing: f.socket (direct copy) or f.Conn (pass-through)
}

// vision is the state Vision keeps for one flow.
type vision struct {
	state *proxy.TrafficState
	// mu serialises Vision's bookkeeping. Xray's two directions each run in a goroutine of their own and update the
	// shared traffic state without a lock; here a read and a write can overlap, so every call into Vision holds mu,
	// except while it waits for the network (lockedReader / lockedWriter give it up around the blocking call).
	mu       sync.Mutex
	input    *bytes.Reader
	rawInput *bytes.Buffer
	ob       *session.Outbound

	// held is how much the TLS layer holds (decrypted but unread, read from the socket but undecrypted) after the
	// latest read from it, and switchHeld the value when the downlink switched: bytes that only Vision's merge step
	// delivers. It is for the tests (they check that the situation happens and ends well) and costs two Len calls.
	held, switchHeld int
	// switchedAt is when the downlink switched (zero if it has not): for the tests and the measurements of how often
	// and how soon Vision switches.
	switchedAt time.Time
}

// newFlow makes the stream over a secured connection: a TCP stream to host:port, or (datagrams) the XUDP multiplexer
// the connection carries datagram frames on (host and port are then ignored).
func newFlow(n *node, ctx context.Context, secured net.Conn, host string, port uint16, datagrams bool) (*flow, error) {
	dest := xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port))
	command := protocol.RequestCommandTCP
	if datagrams {
		dest = xnet.UDPDestination(xnet.DomainAddress(xudpHost), xnet.Port(xudpPort))
		command = protocol.RequestCommandMux
	}
	f := &flow{
		Conn:    secured,
		node:    n,
		socket:  secured,
		ctx:     ctx,
		addons:  &encoding.Addons{Flow: n.s.Flow},
		closed:  make(chan struct{}),
		started: make(chan struct{}),
	}
	f.req = &protocol.RequestHeader{
		Version: encoding.Version,
		User:    n.user,
		Command: command,
		Address: dest.Address,
		Port:    dest.Port,
	}
	if n.s.Flow == vless.XRV {
		in, raw, socket, err := tlsBuffers(secured)
		if err != nil {
			return nil, err
		}
		f.socket = socket
		f.vis = &vision{
			state:    proxy.NewTrafficState(n.user.Account.(*vless.MemoryAccount).ID.Bytes()),
			input:    in,
			rawInput: raw,
			// CanSpliceCopy 3: the connection is not handed to a splice, Vision keeps to copying itself.
			ob: &session.Outbound{Target: dest, CanSpliceCopy: 3},
		}
	}
	return f, nil
}

// start sends the request header with first (which may be empty). Called with wmu held.
func (f *flow) start(first []byte) error {
	if f.vis == nil {
		var hdr bytes.Buffer
		if err := encoding.EncodeRequestHeader(&hdr, f.req, f.addons); err != nil {
			return err
		}
		out := hdr.Bytes()
		if len(first) > 0 {
			out = append(out, first...)
		}
		if _, err := f.Conn.Write(out); err != nil {
			return err
		}
	} else {
		// The header and the first (padded) payload leave in one write, so the header does not travel alone and the
		// server sees one record, however Vision cuts its buffers up.
		out := &firstOut{next: &lockedWriter{Writer: buf.NewWriter(f.Conn), mu: &f.vis.mu}}
		if err := encoding.EncodeRequestHeader(out, f.req, f.addons); err != nil {
			return err
		}
		f.vw = proxy.NewVisionWriter(out, f.vis.state, true, f.ctx, f.Conn, f.vis.ob, nil)
		var mb buf.MultiBuffer
		if len(first) == 0 {
			mb = make(buf.MultiBuffer, 1) // an empty padded write hides the header, as Xray does after its 500 ms
		} else {
			mb = buf.MergeBytes(nil, first)
		}
		f.vis.mu.Lock()
		err := f.vw.WriteMultiBuffer(mb)
		if err == nil {
			err = out.flush()
		}
		f.vis.mu.Unlock()
		if err != nil {
			return err
		}
	}
	f.isStarted = true
	close(f.started)
	return nil
}

// NeedHandshake says the request has not gone out and whoever dials the flow should give it its first write: the proxy
// engine's groups and tunnel look for this (mihomo's EarlyConn) to write the application's first bytes at once. That
// reports a dead server on the dial instead of in the relay, lets racing candidates be told apart (a connection that
// is reset, or a TFO connect that only happens at the first write, must lose the race), and starts a server-speaks-first
// stream. True for every flow until the request is out, as in mihomo's VLESS connection.
func (f *flow) NeedHandshake() bool {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	return !f.isStarted
}

// Write sends p. The first write carries the request; an empty first write sends the request alone (with Vision, an
// empty padded write), which is how a caller that has nothing to send yet starts a server-speaks-first stream.
func (f *flow) Write(p []byte) (int, error) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if len(p) == 0 {
		if f.isStarted {
			return 0, nil
		}
		return 0, f.start(nil)
	}
	if !f.isStarted {
		if err := f.start(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	if f.vis == nil {
		return f.Conn.Write(p)
	}
	if f.upFast == nil {
		f.vis.mu.Lock()
		st := &f.vis.state.Outbound
		if st.UplinkWriterDirectCopy {
			// The previous write ended the padding and asked for the switch; Vision makes it on its next call. An
			// empty call makes it without a network write under the lock.
			if err := f.vw.WriteMultiBuffer(nil); err != nil {
				f.vis.mu.Unlock()
				return 0, err
			}
			f.upFast = f.socket
		} else if !st.IsPadding {
			f.upFast = f.Conn // padding over, Vision passes bytes on unchanged
		}
		f.vis.mu.Unlock()
	}
	if f.upFast != nil {
		return f.upFast.Write(p)
	}
	mb := buf.MergeBytes(nil, p)
	f.vis.mu.Lock()
	err := f.vw.WriteMultiBuffer(mb)
	f.vis.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// openReader waits for the request to be out (a read that comes first sends it empty after firstWriteWait) and reads
// the response header.
func (f *flow) openReader() error {
	select {
	case <-f.started:
	default:
		t := time.NewTimer(firstWriteWait)
		select {
		case <-f.started:
			t.Stop()
		case <-f.closed:
			t.Stop()
			return net.ErrClosed
		case <-t.C:
			f.wmu.Lock()
			var err error
			if !f.isStarted {
				err = f.start(nil)
			}
			f.wmu.Unlock()
			if err != nil {
				return err
			}
		}
	}
	if _, err := encoding.DecodeResponseHeader(f.Conn, f.req); err != nil {
		return err
	}
	if f.vis != nil {
		f.vr = proxy.NewVisionReader(&lockedReader{Reader: buf.NewReader(f.Conn), vis: f.vis}, f.vis.state, false, f.ctx, f.Conn, f.vis.input, f.vis.rawInput, f.vis.ob)
	}
	f.hdrRead = true
	return nil
}

func (f *flow) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	f.rmu.Lock()
	defer f.rmu.Unlock()
	if !f.hdrRead {
		if err := f.openReader(); err != nil {
			return 0, err
		}
	}
	for {
		if !f.pend.IsEmpty() {
			var n int
			f.pend, n = buf.SplitBytes(f.pend, p)
			return n, nil
		}
		if f.rderr != nil {
			return 0, f.rderr
		}
		if f.vis == nil {
			return f.Conn.Read(p)
		}
		if f.downFast != nil {
			return f.downFast.Read(p)
		}
		f.vis.mu.Lock()
		ob := &f.vis.state.Outbound
		if !ob.WithinPaddingBuffers && f.vis.state.NumberOfPacketToFilter <= 0 && !ob.DownlinkReaderDirectCopy {
			// Padding is over and nothing is being filtered: Vision would hand the bytes on unchanged.
			f.downFast = f.Conn
			f.vis.mu.Unlock()
			return f.downFast.Read(p)
		}
		mb, err := f.vr.ReadMultiBuffer() // gives up mu while it waits for the network
		if ob.DownlinkReaderDirectCopy {
			// Vision has merged what the TLS layer still held and now reads the socket itself: from here on so do we.
			f.downRaw = true
			f.downFast = f.socket
			f.vis.switchHeld = f.vis.held
			f.vis.switchedAt = time.Now()
		}
		f.vis.mu.Unlock()
		f.pend = mb
		if err != nil {
			if mb.IsEmpty() {
				// Not remembered: a timeout is not the end of the stream, and a lasting error comes again.
				return 0, err
			}
			f.rderr = err // arrived with data: reported once the data has been read
		}
		// A buffer of padding only comes back empty; read on rather than report a read of nothing.
	}
}

// CloseWrite ends the uplink and leaves the downlink open. The request goes out first if it has not (the server
// answers only a request it has seen).
func (f *flow) CloseWrite() error {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if !f.isStarted {
		if err := f.start(nil); err != nil {
			return err
		}
	}
	// With the outer TLS gone from the uplink (Vision wrote to the socket itself) a TLS close_notify would be read by
	// the server as data of the inner connection; the socket's own half-close is the end of stream.
	target := f.Conn
	if f.upFast == f.socket && f.vis != nil {
		target = f.socket
	}
	if cw, ok := target.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	// A connection that cannot half-close (a chain entry's stream) ends the stream, which is what a relay does for
	// a connection without CloseWrite; reporting an error instead leaves the stream open for nobody to close.
	f.wmu.Unlock()
	err := f.Close()
	f.wmu.Lock()
	return err
}

// Close ends the flow, wakes a read or write blocked on it, and takes it off the node.
func (f *flow) Close() error {
	f.closeOnce.Do(func() {
		close(f.closed)
		f.node.untrack(f)
		f.closeErr = f.Conn.Close()
	})
	return f.closeErr
}

// lockedReader and lockedWriter give the flow's Vision lock up while a call waits for the network, so a blocked read
// does not hold up a write (and the other way round).
type lockedReader struct {
	buf.Reader
	vis *vision
}

func (r *lockedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.vis.mu.Unlock()
	mb, err := r.Reader.ReadMultiBuffer()
	r.vis.mu.Lock()
	r.vis.held = r.vis.input.Len() + r.vis.rawInput.Len()
	return mb, err
}

// firstOut collects what the request header and Vision's first write produce and sends it as one write; after that it
// is a pass-through to the connection. What is collected goes into one pooled buffer, which then travels on as it is
// (the usual case: a header and a first packet fit one buffer); only a first write that does not fit is gathered in a
// slice and cut up again.
type firstOut struct {
	acc  *buf.Buffer // everything so far, while it fits one buffer
	big  []byte      // everything so far, once it does not
	sent bool
	next buf.Writer
}

func (o *firstOut) add(p []byte) {
	if o.big == nil {
		if o.acc == nil {
			o.acc = buf.New()
		}
		if int(o.acc.Available()) >= len(p) {
			_, _ = o.acc.Write(p)
			return
		}
		o.big = append(make([]byte, 0, int(o.acc.Len())+len(p)), o.acc.Bytes()...)
		o.acc.Release()
		o.acc = nil
	}
	o.big = append(o.big, p...)
}

func (o *firstOut) Write(p []byte) (int, error) {
	if o.sent {
		return len(p), o.next.WriteMultiBuffer(buf.MergeBytes(nil, p))
	}
	o.add(p)
	return len(p), nil
}

func (o *firstOut) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if o.sent {
		return o.next.WriteMultiBuffer(mb)
	}
	for _, b := range mb {
		if b != nil {
			o.add(b.Bytes())
		}
	}
	buf.ReleaseMulti(mb)
	return nil
}

// flush sends the collected bytes in one write and switches to pass-through.
func (o *firstOut) flush() error {
	o.sent = true
	switch {
	case o.acc != nil:
		mb := buf.MultiBuffer{o.acc}
		o.acc = nil
		return o.next.WriteMultiBuffer(mb)
	case len(o.big) > 0:
		mb := buf.MergeBytes(nil, o.big)
		o.big = nil
		return o.next.WriteMultiBuffer(mb)
	}
	return nil
}

type lockedWriter struct {
	buf.Writer
	mu *sync.Mutex
}

func (w *lockedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.mu.Unlock()
	err := w.Writer.WriteMultiBuffer(mb)
	w.mu.Lock()
	return err
}

var _ io.ReadWriteCloser = (*flow)(nil)
