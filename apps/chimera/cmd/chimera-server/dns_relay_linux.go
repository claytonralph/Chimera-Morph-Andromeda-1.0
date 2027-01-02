// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// The internet gateway admits DNS (port 53) from VPN clients on the tunnel
// interface. tunnelDNS is what answers there: it relays each client query
// unchanged to the server's own resolvers and returns the reply. It listens
// only on tunnel addresses, so together with the gateway's input rule it is
// reachable only by enrolled VPN clients and never acts as an open resolver.
// It caches nothing and does not interpret answers. relayFilter may answer a
// question itself.

var relayFilter func(device netip.Addr, q []byte) []byte

const (
	dnsMaxMessage     = 65535
	dnsMinMessage     = 12 // header only
	dnsUpstreamWait   = 3 * time.Second
	dnsTCPSessionWait = 10 * time.Second
	dnsExchangeWait   = 10 * time.Second
	dnsMaxTCPQueries  = 64
	dnsMaxInFlight    = 256
)

var resolvConfForRelay = "/etc/resolv.conf"

type tunnelDNS struct {
	upstreams []netip.AddrPort
	filter    func(netip.Addr, []byte) []byte
	slots     chan struct{}
	udp       []*net.UDPConn
	tcp       []net.Listener
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

// systemResolvers reads nameserver entries from the server's resolv.conf.
// Addresses equal to a tunnel address are excluded to prevent a loop.
func systemResolvers(path string, exclude []netip.Addr) ([]netip.AddrPort, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	skip := map[netip.Addr]bool{}
	for _, a := range exclude {
		skip[a.Unmap()] = true
	}
	var out []netip.AddrPort
	s := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(fields[1])
		if err != nil || a.Zone() != "" || a.IsUnspecified() || skip[a.Unmap()] {
			continue
		}
		a = a.Unmap()
		skip[a] = true // avoid repeated attempts to the same resolver
		out = append(out, netip.AddrPortFrom(a, 53))
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("no usable nameserver in " + path)
	}
	return out, nil
}

// validQuery accepts only a standard DNS query message: header present and
// the QR bit clear. Anything else is dropped without a reply.
func validQuery(m []byte) bool {
	return len(m) >= dnsMinMessage && len(m) <= dnsMaxMessage && m[2]&0x80 == 0
}

// validReply checks that an upstream reply is a response to this query.
func validReply(q, r []byte) bool {
	return validQuery(q) && len(r) >= dnsMinMessage && len(r) <= dnsMaxMessage &&
		r[2]&0x80 != 0 && r[2]&0x78 == q[2]&0x78 && r[0] == q[0] && r[1] == q[1]
}

func startTunnelDNS(listen []netip.Addr, upstreams []netip.AddrPort) (*tunnelDNS, error) {
	return startTunnelDNSAt(listen, upstreams, 53)
}

// The production entry point always uses port 53. Tests use an ephemeral port.
func startTunnelDNSAt(listen []netip.Addr, upstreams []netip.AddrPort, port uint16) (*tunnelDNS, error) {
	if len(listen) == 0 {
		return nil, errors.New("no tunnel address to serve DNS on")
	}
	if len(upstreams) == 0 {
		return nil, errors.New("no upstream resolver")
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &tunnelDNS{upstreams: append([]netip.AddrPort(nil), upstreams...), filter: relayFilter, slots: make(chan struct{}, dnsMaxInFlight), ctx: ctx, cancel: cancel}
	for _, a := range listen {
		ap := netip.AddrPortFrom(a, port)
		u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ap))
		if err != nil {
			d.Close()
			return nil, fmt.Errorf("listen DNS udp %s: %w", ap, err)
		}
		d.udp = append(d.udp, u)
		t, err := net.Listen("tcp", u.LocalAddr().(*net.UDPAddr).AddrPort().String())
		if err != nil {
			d.Close()
			return nil, fmt.Errorf("listen DNS tcp %s: %w", ap, err)
		}
		d.tcp = append(d.tcp, t)
	}
	for _, u := range d.udp {
		d.wg.Add(1)
		go d.serveUDP(u)
	}
	for _, t := range d.tcp {
		d.wg.Add(1)
		go d.serveTCP(t)
	}
	return d, nil
}

// Close stops all listeners and waits for in-flight queries to finish.
func (d *tunnelDNS) Close() error {
	d.cancel()
	var errs []error
	for _, u := range d.udp {
		if err := u.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	for _, t := range d.tcp {
		if err := t.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	d.wg.Wait()
	return errors.Join(errs...)
}

func (d *tunnelDNS) acquire() bool {
	if d.ctx.Err() != nil {
		return false
	}
	select {
	case d.slots <- struct{}{}:
		return true
	default:
		return false // overloaded: drop, the client retries
	}
}
func (d *tunnelDNS) release() { <-d.slots }

func (d *tunnelDNS) serveUDP(conn *net.UDPConn) {
	defer d.wg.Done()
	buf := make([]byte, dnsMaxMessage)
	for {
		n, client, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if d.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !validQuery(buf[:n]) {
			continue
		}
		if r := d.blocked(client, buf[:n]); r != nil {
			_, _ = conn.WriteToUDPAddrPort(r, client)
			continue
		}
		if !d.acquire() {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			defer d.release()
			if r := d.exchangeUDP(q); r != nil {
				_, _ = conn.WriteToUDPAddrPort(r, client)
			}
		}()
	}
}

func (d *tunnelDNS) blocked(client netip.AddrPort, q []byte) []byte {
	if d.filter == nil {
		return nil
	}
	return d.filter(client.Addr().Unmap(), q)
}

// exchangeUDP tries each upstream in turn. A truncated UDP reply is passed
// through so the client retries over TCP as usual.
func (d *tunnelDNS) exchangeUDP(q []byte) []byte {
	ctx, cancel := context.WithTimeout(d.ctx, dnsExchangeWait)
	defer cancel()
	buf := make([]byte, dnsMaxMessage)
	for _, up := range d.upstreams {
		if ctx.Err() != nil {
			return nil
		}
		r := exchangeDNSAttempt(ctx, "udp", up, func(c net.Conn) []byte {
			if n, err := c.Write(q); err != nil || n != len(q) {
				return nil
			}
			for {
				n, err := c.Read(buf)
				if err != nil {
					return nil
				}
				if validReply(q, buf[:n]) {
					return append([]byte(nil), buf[:n]...)
				}
			}
		})
		if r != nil {
			return r
		}
	}
	return nil
}

// One deadline covers both connecting and exchanging data. Closing the
// connection on cancellation also interrupts an already-blocked read/write.
func exchangeDNSAttempt(parent context.Context, network string, up netip.AddrPort, exchange func(net.Conn) []byte) []byte {
	ctx, cancel := context.WithTimeout(parent, dnsUpstreamWait)
	defer cancel()
	var dialer net.Dialer
	c, err := dialer.DialContext(ctx, network, up.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return nil
	}
	r := exchange(c)
	if ctx.Err() != nil {
		return nil
	}
	return r
}

func (d *tunnelDNS) serveTCP(l net.Listener) {
	defer d.wg.Done()
	for {
		c, err := l.Accept()
		if err != nil {
			if d.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !d.acquire() {
			c.Close()
			continue
		}
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			defer d.release()
			defer c.Close()
			stop := context.AfterFunc(d.ctx, func() { _ = c.Close() })
			defer stop()
			// DNS-over-TCP clients may reuse a connection for multiple queries.
			// Bound idle time and work per connection, while sharing the relay
			// admission limit with UDP requests.
			for i := 0; i < dnsMaxTCPQueries && d.ctx.Err() == nil; i++ {
				if err := c.SetReadDeadline(time.Now().Add(dnsTCPSessionWait)); err != nil {
					return
				}
				q, err := readTCPMessage(c)
				if err != nil || !validQuery(q) {
					return
				}
				client, _ := netip.ParseAddrPort(c.RemoteAddr().String())
				r := d.blocked(client, q)
				if r == nil {
					r = d.exchangeTCP(q)
				}
				if r == nil || d.ctx.Err() != nil {
					return
				}
				if err := c.SetWriteDeadline(time.Now().Add(dnsTCPSessionWait)); err != nil {
					return
				}
				if err := writeTCPMessage(c, r); err != nil {
					return
				}
			}
		}()
	}
}

func (d *tunnelDNS) exchangeTCP(q []byte) []byte {
	ctx, cancel := context.WithTimeout(d.ctx, dnsExchangeWait)
	defer cancel()
	for _, up := range d.upstreams {
		if ctx.Err() != nil {
			return nil
		}
		r := exchangeDNSAttempt(ctx, "tcp", up, func(c net.Conn) []byte {
			if writeTCPMessage(c, q) != nil {
				return nil
			}
			m, err := readTCPMessage(c)
			if err != nil || !validReply(q, m) {
				return nil
			}
			return m
		})
		if r != nil {
			return r
		}
	}
	return nil
}

func readTCPMessage(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n < dnsMinMessage {
		return nil, errors.New("short DNS message")
	}
	m := make([]byte, n)
	if _, err := io.ReadFull(r, m); err != nil {
		return nil, err
	}
	return m, nil
}

func writeTCPMessage(w io.Writer, m []byte) error {
	if len(m) < dnsMinMessage || len(m) > dnsMaxMessage {
		return errors.New("invalid DNS message length")
	}
	b := make([]byte, 2+len(m))
	binary.BigEndian.PutUint16(b, uint16(len(m)))
	copy(b[2:], m)
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
