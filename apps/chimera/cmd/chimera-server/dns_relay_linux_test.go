// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func dnsQuery(id uint16) []byte {
	q := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(q, id)
	q[2] = 0x01 // RD, QR clear
	binary.BigEndian.PutUint16(q[4:], 1)
	q = append(q, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	return q
}

func answer(q []byte) []byte {
	r := append([]byte(nil), q...)
	r[2] |= 0x80
	return r
}

// fakeUpstream answers over UDP and TCP on a loopback port. If wrongID is
// set, UDP replies carry a different ID first, then the right one.
func fakeUpstream(t *testing.T, wrongID bool) netip.AddrPort {
	t.Helper()
	var u *net.UDPConn
	var l net.Listener
	var ap netip.AddrPort
	var err error
	// TCP and UDP have separate port namespaces. Keep the first socket
	// open and retry collisions without releasing a successful pair.
	for attempt := 0; attempt < 32; attempt++ {
		l, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ap = l.Addr().(*net.TCPAddr).AddrPort()
		u, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(ap))
		if err == nil {
			break
		}
		l.Close()
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatalf("cannot reserve paired loopback listeners: %v", err)
	}
	t.Cleanup(func() { u.Close(); l.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := u.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			r := answer(buf[:n])
			if wrongID {
				bad := append([]byte(nil), r...)
				bad[0] ^= 0xff
				_, _ = u.WriteToUDPAddrPort(bad, from)
			}
			_, _ = u.WriteToUDPAddrPort(r, from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if q, err := readTCPMessage(c); err == nil {
					_ = writeTCPMessage(c, answer(q))
				}
			}()
		}
	}()
	return ap
}

// Use a real local UDP/TCP pair without privileged ports or skip-on-error.
func startTestRelay(t *testing.T, ups []netip.AddrPort) (*tunnelDNS, netip.AddrPort) {
	t.Helper()
	d, err := startTunnelDNSAt([]netip.Addr{netip.MustParseAddr("127.0.0.1")}, ups, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, d.udp[0].LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestTunnelDNSRelaysUDPAndTCP(t *testing.T) {
	_, addr := startTestRelay(t, []netip.AddrPort{fakeUpstream(t, true)})
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := dnsQuery(0x1234)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || !validReply(q, buf[:n]) {
		t.Fatalf("udp reply %x %v", buf[:n], err)
	}
	tc, err := net.DialTimeout("tcp", addr.String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
	q = dnsQuery(0x4321)
	if err := writeTCPMessage(tc, q); err != nil {
		t.Fatal(err)
	}
	r, err := readTCPMessage(tc)
	if err != nil || !validReply(q, r) {
		t.Fatalf("tcp reply %x %v", r, err)
	}
}

func TestTunnelDNSFailsOverToNextUpstream(t *testing.T) {
	dead := netip.MustParseAddrPort("127.0.0.1:9") // discard: no reply
	_, addr := startTestRelay(t, []netip.AddrPort{dead, fakeUpstream(t, false)})
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := dnsQuery(7)
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	_, _ = c.Write(q)
	buf := make([]byte, 512)
	if n, err := c.Read(buf); err != nil || !validReply(q, buf[:n]) {
		t.Fatalf("failover reply %v", err)
	}
}

func TestTunnelDNSDropsNonQueries(t *testing.T) {
	_, addr := startTestRelay(t, []netip.AddrPort{fakeUpstream(t, false)})
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
	for _, m := range [][]byte{{1, 2, 3}, answer(dnsQuery(9))} {
		_, _ = c.Write(m)
	}
	if _, err := c.Read(make([]byte, 512)); err == nil {
		t.Fatal("relay answered a malformed message or a response")
	}
}

func TestTunnelDNSCloseStopsListeners(t *testing.T) {
	d, addr := startTestRelay(t, []netip.AddrPort{fakeUpstream(t, false)})
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp", addr.String(), time.Second); err == nil {
		c.Close()
		t.Fatal("relay still accepting after Close")
	}
}

func TestSystemResolversParsesAndExcludesTunnel(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	body := "# comment\nnameserver 127.0.0.53\nnameserver 10.203.71.1\nnameserver fe80::1%eth0\nnameserver 2001:db8::53\nnameserver bogus\nsearch lan\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := systemResolvers(p, []netip.Addr{netip.MustParseAddr("10.203.71.1")})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"127.0.0.53:53", "[2001:db8::53]:53"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("got %v", got)
		}
	}
	if err := os.WriteFile(p, []byte("nameserver 10.203.71.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := systemResolvers(p, []netip.Addr{netip.MustParseAddr("10.203.71.1")}); err == nil {
		t.Fatal("a resolver list containing only the tunnel address must be refused")
	}
}

func TestDNSMessageValidation(t *testing.T) {
	q := dnsQuery(5)
	if !validQuery(q) || validQuery(answer(q)) || validQuery(q[:5]) {
		t.Fatal("query validation")
	}
	r := answer(q)
	if !validReply(q, r) || validReply(q, q) {
		t.Fatal("reply validation")
	}
	r[1] ^= 1
	if validReply(q, r) {
		t.Fatal("mismatched ID accepted")
	}
}

func TestTunnelDNSReusesTCPConnection(t *testing.T) {
	_, addr := startTestRelay(t, []netip.AddrPort{fakeUpstream(t, false)})
	c, err := net.DialTimeout("tcp", addr.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Pipeline three ordinary queries over a single client connection.
	for i := uint16(1); i <= 3; i++ {
		if err := writeTCPMessage(c, dnsQuery(i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := uint16(1); i <= 3; i++ {
		r, err := readTCPMessage(c)
		if err != nil || !bytes.Equal(r, answer(dnsQuery(i))) {
			t.Fatalf("query %d: %x %v", i, r, err)
		}
	}
}

func TestTunnelDNSCloseInterruptsStalledUpstream(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			seen := make(chan error, 1)
			var up netip.AddrPort
			if network == "udp" {
				u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer u.Close()
				up = u.LocalAddr().(*net.UDPAddr).AddrPort()
				go func() { _, _, err := u.ReadFromUDP(make([]byte, 512)); seen <- err }()
			} else {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				up = l.Addr().(*net.TCPAddr).AddrPort()
				go func() {
					c, err := l.Accept()
					if err != nil {
						seen <- err
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					_, err = readTCPMessage(c)
					seen <- err
					// No reply; observe the relay closing the upstream connection.
					_, _ = c.Read(make([]byte, 1))
				}()
			}
			d, addr := startTestRelay(t, []netip.AddrPort{up})
			c, err := net.DialTimeout(network, addr.String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if network == "udp" {
				_, err = c.Write(dnsQuery(9))
			} else {
				err = writeTCPMessage(c, dnsQuery(9))
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-seen:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("upstream did not receive request")
			}
			closed := make(chan error, 1)
			go func() { closed <- d.Close() }()
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("relay shutdown waited for upstream timeout")
			}
			if len(d.slots) != 0 {
				t.Fatal("admission slot leaked")
			}
		})
	}
}

type shortDNSWriter struct {
	bytes.Buffer
	stalled bool
}

func (w *shortDNSWriter) Write(p []byte) (int, error) {
	if w.stalled {
		return 0, nil
	}
	if len(p) > 3 {
		p = p[:3]
	}
	return w.Buffer.Write(p)
}
func TestDNSFramingHandlesShortWrites(t *testing.T) {
	w := &shortDNSWriter{}
	q := dnsQuery(5)
	if err := writeTCPMessage(w, q); err != nil {
		t.Fatal(err)
	}
	got, err := readTCPMessage(&w.Buffer)
	if err != nil || !bytes.Equal(got, q) {
		t.Fatalf("invalid frame %x %v", got, err)
	}
	if err := writeTCPMessage(&shortDNSWriter{stalled: true}, q); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected short write, got %v", err)
	}
	if err := writeTCPMessage(w, []byte{1, 2}); err == nil {
		t.Fatal("short frame accepted")
	}
}

func TestDNSReplyRejectsWrongOpcodeAndMalformedQuery(t *testing.T) {
	q := dnsQuery(9)
	r := answer(q)
	r[2] ^= 0x08
	if validReply(q, r) || validReply(nil, answer(q)) {
		t.Fatal("invalid reply accepted")
	}
}

func TestSystemResolversDeduplicatesMappedIPv4(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(p, []byte("nameserver 127.0.0.1\nnameserver ::ffff:127.0.0.1\nnameserver 10.1.1.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := systemResolvers(p, []netip.Addr{netip.MustParseAddr("::ffff:10.1.1.1")})
	if err != nil || len(got) != 1 || got[0].String() != "127.0.0.1:53" {
		t.Fatalf("got %v %v", got, err)
	}
}
