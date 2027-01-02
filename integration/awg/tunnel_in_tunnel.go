// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// tunnelInTunnel is the network that the first server's tunnel leads to, for
// the few things that use it directly: the second server's encrypted packets,
// the first server's key renewal and its echo. To the first device it looks
// like a tunnel interface. It speaks just enough IPv4 and UDP.
type tunnelInTunnel struct {
	system    awgtun.Device
	local     netip.Addr
	first     netip.Addr
	mtu       int
	endpoints []netip.AddrPort
	out       chan []byte
	events    chan awgtun.Event
	done      chan struct{}
	closing   sync.Once
	closeErr  error
	onClose   func() error
	ids       atomic.Uint32

	target   atomic.Int32 // which endpoint of the second server is in use
	lastHere atomic.Int64 // when it was last heard, in Unix milliseconds
	lastSent atomic.Int64

	mu    sync.Mutex
	ports map[uint16]func(from netip.AddrPort, payload []byte)
	echo  map[uint16]func()
	seq   uint16
	parts map[fragmentKey]*fragments
}

const (
	ipv4Header    = 20
	udpHeader     = 8
	protocolICMP  = 1
	protocolUDP   = 17
	hopQueue      = 1024
	hopEndpointIn = 10 * time.Second // without an answer, try the next one
	fragmentsWait = 3 * time.Second
	fragmentsMost = 64
)

var errHopClosed = net.ErrClosed

func newTunnelInTunnel(system awgtun.Device, p *secondServerPlan, onClose func() error) *tunnelInTunnel {
	t := &tunnelInTunnel{system: system, local: p.local, first: p.first, mtu: p.firstMTU, endpoints: p.endpoints, onClose: onClose,
		out: make(chan []byte, hopQueue), events: make(chan awgtun.Event, 1), done: make(chan struct{}),
		ports: map[uint16]func(netip.AddrPort, []byte){}, echo: map[uint16]func(){}, parts: map[fragmentKey]*fragments{}}
	t.ids.Store(rand.Uint32())
	return t
}

// ---- the tunnel interface that the first device sees

func (t *tunnelInTunnel) File() *os.File              { return t.system.File() }
func (t *tunnelInTunnel) MTU() (int, error)           { return t.mtu, nil }
func (t *tunnelInTunnel) Name() (string, error)       { return t.system.Name() }
func (t *tunnelInTunnel) Events() <-chan awgtun.Event { return t.events }
func (t *tunnelInTunnel) BatchSize() int              { return t.system.BatchSize() }

func (t *tunnelInTunnel) Close() error {
	t.closing.Do(func() {
		close(t.done)
		t.closeErr = t.onClose()
		close(t.events)
	})
	return t.closeErr
}

func (t *tunnelInTunnel) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	put := func(i int, packet []byte) { sizes[i] = copy(bufs[i][offset:], packet) }
	select {
	case <-t.done:
		return 0, os.ErrClosed
	case packet := <-t.out:
		put(0, packet)
	}
	for n := 1; ; n++ {
		if n == len(bufs) {
			return n, nil
		}
		select {
		case packet := <-t.out:
			put(n, packet)
		default:
			return n, nil
		}
	}
}

func (t *tunnelInTunnel) Write(bufs [][]byte, offset int) (int, error) {
	bytes := 0
	for _, b := range bufs {
		t.receive(b[offset:])
		bytes += len(b) - offset
	}
	// The same count as the system's tunnel reports, see normalizeNativeWrite.
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		return bytes, nil
	}
	return len(bufs), nil
}

// ---- IPv4 and UDP

func (t *tunnelInTunnel) send(packet []byte) error {
	select {
	case <-t.done:
		return errHopClosed
	case t.out <- packet:
		return nil
	}
}

// sendIP wraps a payload, in pieces if it does not fit into the first tunnel.
func (t *tunnelInTunnel) sendIP(to netip.Addr, protocol byte, payload []byte) error {
	id := uint16(t.ids.Add(1))
	most := t.mtu - ipv4Header
	if len(payload) > most {
		most &^= 7
	}
	for at := 0; ; at += most {
		end, more := len(payload), uint16(0)
		if end-at > most {
			end, more = at+most, 0x2000
		}
		packet := make([]byte, ipv4Header+end-at)
		packet[0], packet[8], packet[9] = 0x45, 64, protocol
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		binary.BigEndian.PutUint16(packet[4:], id)
		binary.BigEndian.PutUint16(packet[6:], uint16(at/8)|more)
		from4, to4 := t.local.As4(), to.As4()
		copy(packet[12:], from4[:])
		copy(packet[16:], to4[:])
		binary.BigEndian.PutUint16(packet[10:], ^foldSum(addSum(0, packet[:ipv4Header])))
		copy(packet[ipv4Header:], payload[at:end])
		if err := t.send(packet); err != nil || more == 0 {
			return err
		}
	}
}

func (t *tunnelInTunnel) sendUDP(from uint16, to netip.AddrPort, payload []byte) error {
	if len(payload) > 65535-ipv4Header-udpHeader {
		return errors.New("packet too big")
	}
	d := make([]byte, udpHeader+len(payload))
	binary.BigEndian.PutUint16(d, from)
	binary.BigEndian.PutUint16(d[2:], to.Port())
	binary.BigEndian.PutUint16(d[4:], uint16(len(d)))
	copy(d[udpHeader:], payload)
	from4, to4 := t.local.As4(), to.Addr().As4()
	sum := addSum(addSum(uint64(protocolUDP)+uint64(len(d)), from4[:]), to4[:])
	check := ^foldSum(addSum(sum, d))
	if check == 0 {
		check = 0xffff
	}
	binary.BigEndian.PutUint16(d[6:], check)
	return t.sendIP(to.Addr(), protocolUDP, d)
}

func addSum(sum uint64, b []byte) uint64 {
	for len(b) >= 4 {
		sum += uint64(binary.BigEndian.Uint32(b))
		b = b[4:]
	}
	if len(b) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint64(b[0]) << 8
	}
	return sum
}

func foldSum(sum uint64) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// receive takes a packet that the first server sent. Anything that nobody here
// waits for is dropped: nothing of it may reach the computer.
func (t *tunnelInTunnel) receive(p []byte) {
	if len(p) < ipv4Header || p[0]>>4 != 4 {
		return
	}
	header, size := int(p[0]&15)*4, int(binary.BigEndian.Uint16(p[2:]))
	if header < ipv4Header || size < header || size > len(p) || netip.AddrFrom4([4]byte(p[16:20])) != t.local {
		return
	}
	from, protocol, payload := netip.AddrFrom4([4]byte(p[12:16])), p[9], p[header:size]
	if where := binary.BigEndian.Uint16(p[6:]); where&0x3fff != 0 {
		key := fragmentKey{from: from, id: binary.BigEndian.Uint16(p[4:]), protocol: protocol}
		if payload = t.join(key, int(where&0x1fff)*8, where&0x2000 != 0, payload); payload == nil {
			return
		}
	}
	switch protocol {
	case protocolUDP:
		if len(payload) < udpHeader {
			return
		}
		size := int(binary.BigEndian.Uint16(payload[4:]))
		if size < udpHeader || size > len(payload) {
			return
		}
		t.mu.Lock()
		take := t.ports[binary.BigEndian.Uint16(payload[2:])]
		t.mu.Unlock()
		if take != nil {
			take(netip.AddrPortFrom(from, binary.BigEndian.Uint16(payload)), payload[udpHeader:size])
		}
	case protocolICMP:
		if len(payload) >= 8 && payload[0] == 0 && from == t.first && binary.BigEndian.Uint16(payload[4:]) == autopilotEchoID {
			seq := binary.BigEndian.Uint16(payload[6:])
			t.mu.Lock()
			answered := t.echo[seq]
			delete(t.echo, seq)
			t.mu.Unlock()
			if answered != nil {
				answered()
			}
		}
	}
}

type fragmentKey struct {
	from     netip.Addr
	id       uint16
	protocol byte
}

type fragments struct {
	began time.Time
	data  []byte
	have  map[int]int // start of a piece: its length
	size  int         // known once the last piece is here
}

// join puts pieces together and returns the whole when it is complete.
func (t *tunnelInTunnel) join(key fragmentKey, at int, more bool, piece []byte) []byte {
	if len(piece) == 0 || at+len(piece) > 65535 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.parts[key]
	if f == nil {
		for k, old := range t.parts {
			if time.Since(old.began) > fragmentsWait {
				delete(t.parts, k)
			}
		}
		if len(t.parts) >= fragmentsMost {
			return nil
		}
		f = &fragments{began: time.Now(), have: map[int]int{}}
		t.parts[key] = f
	}
	if need := at + len(piece); need > len(f.data) {
		f.data = append(f.data, make([]byte, need-len(f.data))...)
	}
	copy(f.data[at:], piece)
	f.have[at] = len(piece)
	if !more {
		f.size = at + len(piece)
	}
	if f.size == 0 {
		return nil
	}
	for next := 0; next < f.size; {
		n := f.have[next]
		if n == 0 {
			return nil
		}
		next += n
	}
	delete(t.parts, key)
	return f.data[:f.size]
}

// listen gives a free port to take.
func (t *tunnelInTunnel) listen(take func(from netip.AddrPort, payload []byte)) uint16 {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		port := uint16(20000 + rand.IntN(40000))
		if t.ports[port] == nil {
			t.ports[port] = take
			return port
		}
	}
}

func (t *tunnelInTunnel) release(port uint16) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.ports, port)
}

// ---- echo to the first server, which Autopilot judges the connection by

const autopilotEchoID = 0xc417

func (t *tunnelInTunnel) ping(finish func(autopilotProbeResult)) {
	begin := time.Now()
	t.mu.Lock()
	t.seq++
	seq := t.seq
	t.echo[seq] = func() { finish(autopilotProbeResult{rtt: time.Since(begin)}) }
	t.mu.Unlock()
	m := make([]byte, 16)
	m[0] = 8 // echo request
	binary.BigEndian.PutUint16(m[4:], autopilotEchoID)
	binary.BigEndian.PutUint16(m[6:], seq)
	copy(m[8:], "chimera!")
	binary.BigEndian.PutUint16(m[2:], ^foldSum(addSum(0, m)))
	go func() { _ = t.sendIP(t.first, protocolICMP, m) }() // never holds up Autopilot
	time.AfterFunc(2*time.Second, func() {
		t.mu.Lock()
		_, lost := t.echo[seq]
		delete(t.echo, seq)
		t.mu.Unlock()
		if lost {
			finish(autopilotProbeResult{lost: true})
		}
	})
}

// ---- a UDP connection to the first server

type hopConn struct {
	t       *tunnelInTunnel
	port    uint16
	to      netip.AddrPort
	in      chan []byte
	done    chan struct{}
	closing sync.Once
}

func (t *tunnelInTunnel) dialUDP(to netip.AddrPort) net.Conn {
	c := &hopConn{t: t, to: to, in: make(chan []byte, 16), done: make(chan struct{})}
	c.port = t.listen(func(from netip.AddrPort, payload []byte) {
		if from != to {
			return
		}
		select {
		case c.in <- append([]byte(nil), payload...):
		default:
		}
	})
	return c
}

func (c *hopConn) Read(b []byte) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	case <-c.t.done:
		return 0, net.ErrClosed
	case m := <-c.in:
		return copy(b, m), nil
	}
}

func (c *hopConn) Write(b []byte) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	return len(b), c.t.sendUDP(c.port, c.to, b)
}

func (c *hopConn) Close() error {
	c.closing.Do(func() {
		c.t.release(c.port)
		close(c.done)
	})
	return nil
}

func (c *hopConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.t.local, c.port))
}
func (c *hopConn) RemoteAddr() net.Addr             { return net.UDPAddrFromAddrPort(c.to) }
func (c *hopConn) SetDeadline(time.Time) error      { return nil }
func (c *hopConn) SetReadDeadline(time.Time) error  { return nil }
func (c *hopConn) SetWriteDeadline(time.Time) error { return nil }

// ---- the second device's way out

// hopBind sends the second device's packets through the first tunnel. Which of
// the second server's ports it uses is decided here, not by the device.
type hopBind struct {
	t      *tunnelInTunnel
	mu     sync.Mutex
	port   uint16
	closed chan struct{}
}

type hopPacket struct{ payload []byte }

func (b *hopBind) Open(uint16) ([]awgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed != nil {
		return nil, 0, awgconn.ErrBindAlreadyOpen
	}
	in, closed := make(chan hopPacket, hopQueue), make(chan struct{})
	b.closed = closed
	b.port = b.t.listen(func(from netip.AddrPort, payload []byte) {
		if from != b.t.endpoint() {
			return
		}
		b.t.lastHere.Store(time.Now().UnixMilli())
		select {
		case in <- hopPacket{append([]byte(nil), payload...)}:
		default: // as a full socket buffer would
		}
	})
	always := hopEndpoint(b.t.endpoints[0])
	receive := func(packets [][]byte, sizes []int, eps []awgconn.Endpoint) (int, error) {
		put := func(i int, p hopPacket) { sizes[i], eps[i] = copy(packets[i], p.payload), always }
		select {
		case <-closed:
			return 0, net.ErrClosed
		case <-b.t.done:
			return 0, net.ErrClosed
		case p := <-in:
			put(0, p)
		}
		n := 1
		for ; n < len(packets); n++ {
			select {
			case p := <-in:
				put(n, p)
				continue
			default:
			}
			break
		}
		return n, nil
	}
	return []awgconn.ReceiveFunc{receive}, b.port, nil
}

func (b *hopBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed != nil {
		b.t.release(b.port)
		close(b.closed)
		b.closed = nil
	}
	return nil
}

func (b *hopBind) SetMark(uint32) error { return nil }
func (b *hopBind) BatchSize() int       { return 32 }

func (b *hopBind) Send(bufs [][]byte, _ awgconn.Endpoint) error {
	b.mu.Lock()
	port, open := b.port, b.closed != nil
	b.mu.Unlock()
	if !open {
		return net.ErrClosed
	}
	to := b.t.endpoint()
	for _, buf := range bufs {
		if err := b.t.sendUDP(port, to, buf); err != nil {
			return err
		}
	}
	b.t.lastSent.Store(time.Now().UnixMilli())
	return nil
}

func (b *hopBind) ParseEndpoint(s string) (awgconn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return hopEndpoint(a), err
}

func (t *tunnelInTunnel) endpoint() netip.AddrPort {
	return t.endpoints[int(t.target.Load())%len(t.endpoints)]
}

// keepTrying goes on to the second server's next port when one is silent.
func (t *tunnelInTunnel) keepTrying() {
	if len(t.endpoints) < 2 {
		return
	}
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		changed := time.Now()
		for {
			select {
			case <-t.done:
				return
			case <-tick.C:
			}
			silent := time.Since(time.UnixMilli(t.lastHere.Load()))
			sending := time.Since(time.UnixMilli(t.lastSent.Load())) < hopEndpointIn
			if sending && silent > 3*hopEndpointIn && time.Since(changed) > hopEndpointIn || sending && t.lastHere.Load() == 0 && time.Since(changed) > hopEndpointIn {
				t.target.Add(1)
				changed = time.Now()
			}
		}
	}()
}

type hopEndpoint netip.AddrPort

func (hopEndpoint) ClearSrc()             {}
func (hopEndpoint) SrcToString() string   { return "" }
func (e hopEndpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e hopEndpoint) DstToBytes() []byte  { b, _ := netip.AddrPort(e).MarshalBinary(); return b }
func (e hopEndpoint) DstIP() netip.Addr   { return netip.AddrPort(e).Addr() }
func (hopEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
