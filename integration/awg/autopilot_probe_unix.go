// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package awgadapter

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type autopilotProbe struct {
	target netip.Addr
	once   sync.Once
	icmp   net.PacketConn
	ping   bool // the system numbers the requests, see openPing
	seq    uint16

	via *tunnelInTunnel // with a second server: the way to the first

	mu      sync.Mutex
	pending map[uint16]time.Time
	done    []autopilotProbeResult
}

const autopilotProbeTimeout = 2 * time.Second

// autopilotProbeID marks Chimera's echo requests.
const autopilotProbeID = 0xc417

func (p *autopilotProbe) open() {
	p.pending = map[uint16]time.Time{}
	if c, err := net.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		p.icmp = c
	} else if c, err := openPing(); err == nil {
		p.icmp, p.ping = c, true
	}
	if p.icmp != nil {
		go p.readICMP(p.icmp) // replies are timed when they arrive, not when collected
	}
}

// openPing opens the kind of ping socket that Android, and most Linux systems,
// give to every program. The system fills in the identifier and hands over
// only the answers to this socket.
func openPing() (net.PacketConn, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	_ = unix.SetNonblock(fd, true)
	f := os.NewFile(uintptr(fd), "ping")
	defer f.Close()
	return net.FilePacketConn(f)
}

func (p *autopilotProbe) finish(r autopilotProbeResult) {
	p.mu.Lock()
	if len(p.done) < 64 {
		p.done = append(p.done, r)
	}
	p.mu.Unlock()
}

// send fires one probe and never blocks the Autopilot loop.
func (p *autopilotProbe) send() {
	if p == nil || !p.target.Is4() {
		return
	}
	if p.via != nil {
		p.via.ping(p.finish)
		return
	}
	p.once.Do(p.open)
	p.seq++
	if p.icmp != nil {
		p.expire()
		msg := make([]byte, 16)
		msg[0] = 8 // echo request
		binary.BigEndian.PutUint16(msg[4:], autopilotProbeID)
		binary.BigEndian.PutUint16(msg[6:], p.seq)
		copy(msg[8:], "chimera!")
		binary.BigEndian.PutUint16(msg[2:], icmpChecksum(msg))
		_ = p.icmp.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		var to net.Addr = &net.IPAddr{IP: p.target.AsSlice()}
		if p.ping {
			to = &net.UDPAddr{IP: p.target.AsSlice()}
		}
		if _, err := p.icmp.WriteTo(msg, to); err == nil {
			p.mu.Lock()
			p.pending[p.seq] = time.Now()
			p.mu.Unlock()
			return
		}
	}
	// DNS fallback: a query for the root NS record, 17 bytes of question.
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.target, 53)))
	if err != nil {
		return
	}
	q := []byte{byte(p.seq >> 8), byte(p.seq), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	_ = c.SetDeadline(time.Now().Add(autopilotProbeTimeout))
	sent := time.Now()
	if _, err := c.Write(q); err != nil {
		_ = c.Close()
		return
	}
	go func() {
		defer c.Close()
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err == nil && n >= 2 && buf[0] == q[0] && buf[1] == q[1] {
			p.finish(autopilotProbeResult{rtt: time.Since(sent)})
			return
		}
		p.finish(autopilotProbeResult{lost: true})
	}()
}

// readICMP receives echo replies until the socket is closed.
func (p *autopilotProbe) readICMP(c net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		arrived := time.Now()
		var ip net.IP
		switch a := from.(type) {
		case *net.IPAddr:
			ip = a.IP
		case *net.UDPAddr:
			ip = a.IP
		}
		if n < 8 || buf[0] != 0 || !p.ping && binary.BigEndian.Uint16(buf[4:]) != autopilotProbeID {
			continue
		}
		if a, ok := netip.AddrFromSlice(ip); !ok || a.Unmap() != p.target {
			continue
		}
		seq := binary.BigEndian.Uint16(buf[6:])
		p.mu.Lock()
		at, ok := p.pending[seq]
		delete(p.pending, seq)
		p.mu.Unlock()
		if ok {
			p.finish(autopilotProbeResult{rtt: arrived.Sub(at)})
		}
	}
}

// expire turns probes that went unanswered into losses.
func (p *autopilotProbe) expire() {
	p.mu.Lock()
	var expired int
	for seq, at := range p.pending {
		if time.Since(at) > autopilotProbeTimeout {
			delete(p.pending, seq)
			expired++
		}
	}
	p.mu.Unlock()
	for ; expired > 0; expired-- {
		p.finish(autopilotProbeResult{lost: true})
	}
}

// results returns the probes completed since the last call.
func (p *autopilotProbe) results() []autopilotProbeResult {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.done
	p.done = nil
	return out
}

func (p *autopilotProbe) close() {
	if p != nil && p.icmp != nil {
		_ = p.icmp.Close()
	}
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
