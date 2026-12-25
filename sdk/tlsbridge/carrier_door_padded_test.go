// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/door"
)

func TestTLSCertificateOwnershipAndKeyBinding(t *testing.T) {
	f := credentials(t)
	original := bytes.Clone(f.server.Certificate[0])
	cfg, err := config(f.server, f.roots)
	if err != nil {
		t.Fatal(err)
	}
	f.server.Certificate[0][0] ^= 0xff
	if !bytes.Equal(cfg.Certificates[0].Certificate[0], original) {
		t.Fatal("TLS config retained caller-owned certificate bytes")
	}

	badKey := f.server
	badKey.Certificate = [][]byte{original}
	badKey.PrivateKey = f.client.PrivateKey
	if _, err := config(badKey, f.roots); err == nil {
		t.Fatal("certificate/private key mismatch accepted")
	}
	badChain := f.server
	badChain.Certificate = [][]byte{f.caDER, original}
	if _, err := config(badChain, f.roots); err == nil {
		t.Fatal("CA accepted as leaf")
	}
	duplicate := f.server
	duplicate.Certificate = [][]byte{original, original}
	if _, err := config(duplicate, f.roots); err == nil {
		t.Fatal("duplicate certificate chain accepted")
	}
}

func TestListenerCopiesCertificateMaterial(t *testing.T) {
	f := credentials(t)
	original := bytes.Clone(f.server.Certificate[0])
	local, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:41001")
	peer, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:41002")
	l, err := NewListener(ListenerConfig{
		Certificate: f.server, Roots: f.roots, Pins: [][32]byte{f.pin},
		Endpoint:       Endpoint{Local: *local, Peer: *peer},
		MaxConnections: 1, ReadIdle: DefaultReadIdle,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.server.Certificate[0][0] ^= 0xff
	if !bytes.Equal(l.cfg.Certificate.Certificate[0], original) {
		t.Fatal("listener retained caller-owned certificate bytes")
	}
}

func TestSecondServeClosesRejectedListener(t *testing.T) {
	f := credentials(t)
	local, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:41011")
	peer, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:41012")
	l, err := NewListener(ListenerConfig{
		Certificate: f.server, Roots: f.roots, Pins: [][32]byte{f.pin},
		Endpoint:       Endpoint{Local: *local, Peer: *peer},
		MaxConnections: 1, ReadIdle: DefaultReadIdle,
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	if err := l.Serve(context.Background(), first); err == nil {
		t.Fatal("closed first listener accepted")
	}
	second, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Serve(context.Background(), second); err == nil {
		t.Fatal("second Serve accepted")
	}
	if _, err := second.Accept(); err == nil {
		t.Fatal("rejected listener ownership leaked")
	}
}

func TestLocalCredentialPEMCompleteness(t *testing.T) {
	f := credentials(t)
	der, err := x509.MarshalPKCS8PrivateKey(f.server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate[0]})
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caDER})
	other := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.client.Certificate[0]})
	join := func(a, b []byte) []byte { return append(append([]byte(nil), a...), b...) }
	for _, tc := range []struct {
		name      string
		cert, key []byte
		ok        bool
	}{
		{"leaf", leaf, key, true},
		{"leaf and CA", join(leaf, ca), key, true},
		{"duplicate key", leaf, join(key, key), false},
		{"unexpected private content", leaf, join(key, []byte("trailing")), false},
		{"wrong key label", leaf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), false},
		{"malformed key", leaf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid")}), false},
		{"duplicate certificate", join(leaf, leaf), key, false},
		{"wrong chain order", join(ca, leaf), key, false},
		{"unrelated leaf", join(leaf, other), key, false},
		{"embedded private key", join(leaf, key), key, false},
		{"trailing certificate data", join(leaf, []byte("trailing")), key, false},
		{"empty certificate", nil, key, false},
		{"empty key", leaf, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateLocalCredentialPEM(tc.cert, tc.key)
			if (err == nil) != tc.ok {
				t.Fatal("incorrect local credential decision", err)
			}
		})
	}
}

type doorFixture struct {
	fixture
	site     tls.Certificate
	sitePool *x509.CertPool
}

func doorCredentials(t *testing.T) doorFixture {
	t.Helper()
	der, key, err := door.SelfSigned("web-7.example.net", []net.IP{net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.ParsePKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return doorFixture{fixture: credentials(t), site: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}, sitePool: pool}
}

func doorListener(t *testing.T, f doorFixture, ep Endpoint, padded bool, extraPins ...[32]byte) (*Listener, string) {
	t.Helper()
	site, err := door.NewSite("", []byte("tlsbridge-test"), `h3=":443"; ma=86400`)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewListener(ListenerConfig{Certificate: f.site, Roots: f.roots, Pins: append([][32]byte{f.pin}, extraPins...), Endpoint: ep, MaxConnections: 1, ReadIdle: time.Minute, Padded: padded, Door: &DoorConfig{Site: site}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("door listener did not stop")
		}
	})
	return m, ln.Addr().String()
}

// browser fetches a page the way a browser or a prober does: no client
// certificate, offering h2 and http/1.1. It records whether the server asked
// for a client certificate.
func browser(t *testing.T, addr string, f doorFixture, h2 bool) (resp *http.Response, body string, asked bool) {
	t.Helper()
	var p http.Protocols
	p.SetHTTP1(!h2)
	p.SetHTTP2(h2)
	tr := &http.Transport{Protocols: &p, TLSClientConfig: &tls.Config{RootCAs: f.sitePool, ServerName: "127.0.0.1",
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked = true
			return &tls.Certificate{}, nil
		}}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	r, err := c.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	return r, string(b), asked
}

func TestDoorShowsAWebsiteToBrowsersAndProbers(t *testing.T) {
	f := doorCredentials(t)
	ep, _ := makeEndpoint(t)
	m, addr := doorListener(t, f, ep, true)
	for _, h2 := range []bool{true, false} {
		r, body, asked := browser(t, addr, f, h2)
		if r.StatusCode != 200 || !strings.Contains(body, "<!DOCTYPE html>") {
			t.Fatalf("h2=%v: %d %q", h2, r.StatusCode, body)
		}
		if (r.ProtoMajor == 2) != h2 {
			t.Fatalf("h2=%v: served %s", h2, r.Proto)
		}
		if asked {
			t.Fatal("the server asked a visitor for a client certificate")
		}
		if r.Header.Get("Alt-Svc") == "" {
			t.Fatal("no Alt-Svc for HTTP/3")
		}
		if cs := r.TLS; cs == nil || len(cs.PeerCertificates) != 1 || !bytes.Equal(cs.PeerCertificates[0].Raw, f.site.Certificate[0]) {
			t.Fatal("not the website certificate")
		}
		if strings.Contains(strings.ToLower(body), "chimera") {
			t.Fatal("the website names Chimera")
		}
	}
	if m.Stats().Visitors < 2 || m.Stats().Admitted != 0 {
		t.Fatalf("stats %+v", m.Stats())
	}
}

// knockAndRead sends raw bytes after a website handshake and returns what
// the server answers.
func knockAndRead(t *testing.T, addr string, f doorFixture, send func(*tls.Conn) []byte) string {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: f.sitePool, ServerName: "127.0.0.1", NextProtos: websiteALPN})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	payload := send(c)
	// Whatever was knocked, an HTTP request follows: a visitor gets the
	// website's answer to it.
	if _, err := c.Write(append(payload, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"...)); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	return line
}

func TestDoorReplayedOrForeignKnocksJustGetTheWebsite(t *testing.T) {
	f := doorCredentials(t)
	ep, _ := makeEndpoint(t)
	m, addr := doorListener(t, f, ep, false)
	// A knock recorded from one session, replayed on another.
	var recorded []byte
	got := knockAndRead(t, addr, f, func(c *tls.Conn) []byte {
		ekm, _ := door.Exporter(c.ConnectionState())
		proof, _ := door.Prove(f.client, ekm, door.PurposeTLS)
		var b bytes.Buffer
		_ = door.WriteKnock(&b, proof)
		recorded = b.Bytes()
		return nil
	})
	if !strings.HasPrefix(got, "HTTP/1.1 200") {
		t.Fatalf("plain request: %q", got)
	}
	if got := knockAndRead(t, addr, f, func(*tls.Conn) []byte { return recorded }); !strings.HasPrefix(got, "HTTP/1.1 400") {
		t.Fatalf("replayed knock: %q", got)
	}
	// A valid proof from a device the server does not admit.
	if got := knockAndRead(t, addr, f, func(c *tls.Conn) []byte {
		ekm, _ := door.Exporter(c.ConnectionState())
		proof, _ := door.Prove(f.other, ekm, door.PurposeTLS)
		var b bytes.Buffer
		_ = door.WriteKnock(&b, proof)
		return b.Bytes()
	}); !strings.HasPrefix(got, "HTTP/1.1 400") {
		t.Fatalf("unadmitted device: %q", got)
	}
	if m.Stats().Admitted != 0 {
		t.Fatal("a replayed or foreign knock was admitted")
	}
}

func TestDoorDeviceRefusesAnotherCertificate(t *testing.T) {
	f := doorCredentials(t)
	ep, _ := makeEndpoint(t)
	_, addr := doorListener(t, f, ep, true)
	other := doorCredentials(t) // a different website certificate
	clientEP, _ := makeEndpoint(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := StartClientDoor(ctx, addr, "127.0.0.1", f.client, other.sitePool, clientEP, time.Minute, true); err == nil {
		t.Fatal("device knocked on a server with the wrong certificate")
	}
}

func TestDoorConfigValidation(t *testing.T) {
	f := doorCredentials(t)
	ep, _ := makeEndpoint(t)
	base := ListenerConfig{Certificate: f.site, Roots: f.roots, Pins: [][32]byte{f.pin}, Endpoint: ep, MaxConnections: 1, ReadIdle: time.Minute}
	for _, d := range []*DoorConfig{{}, {Site: http.NotFoundHandler(), MaxVisitors: 5000}} {
		c := base
		c.Door = d
		if _, err := NewListener(c); err == nil {
			t.Fatalf("accepted %+v", d)
		}
	}
}

// Plain HTTP on the TLS port gets the same answer as from Go's HTTPS server.
func TestDoorAnswersPlainHTTPLikeAnHTTPSServer(t *testing.T) {
	f := doorCredentials(t)
	ep, _ := makeEndpoint(t)
	_, addr := doorListener(t, f, ep, true)
	if want := probePlain(t, addr); want != "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n" {
		t.Fatalf("plain HTTP answer %q", want)
	}
}

func probePlain(t *testing.T, addr string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(c)
	return string(b)
}

// Two devices on the TLS carrier at once: each session reaches the backend
// from its own UDP port (so WireGuard tells the devices apart), and the
// backend's replies reach the right device.
func TestDoorCarriesSeveralDevicesAtOnce(t *testing.T) {
	f := doorCredentials(t)
	serverEP, backend := makeEndpoint(t)
	m, addr := doorListener(t, f, serverEP, true, sha256.Sum256(f.other.Certificate[0]))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type device struct {
		ep   Endpoint
		peer *net.UDPConn
	}
	var devs []device
	for _, cred := range []tls.Certificate{f.client, f.other} {
		ep, peer := makeEndpoint(t)
		w, err := StartClientDoor(ctx, addr, "127.0.0.1", cred, f.sitePool, ep, time.Minute, true)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		devs = append(devs, device{ep, peer})
	}
	waitFor(t, func() bool { return m.Stats().Active == 2 })
	buf := make([]byte, MaxPacket)
	from := map[string]int{}
	for i, d := range devs {
		msg := []byte{byte('A' + i), 1, 2, 3}
		if _, err := d.peer.WriteToUDP(msg, &d.ep.Local); err != nil {
			t.Fatal(err)
		}
		backend.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, src, err := backend.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("device %d up: %v", i, err)
		}
		from[src.String()] = i
	}
	if len(from) != 2 {
		t.Fatalf("both devices reached the backend from one address: %v", from)
	}
	for src, i := range from {
		a, _ := net.ResolveUDPAddr("udp4", src)
		reply := []byte{byte('a' + i), 9}
		if _, err := backend.WriteToUDP(reply, a); err != nil {
			t.Fatal(err)
		}
		devs[i].peer.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := devs[i].peer.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], reply) {
			t.Fatalf("reply for device %d went astray: %q %v", i, buf[:n], err)
		}
	}
}

func doorListenerVisitors(t *testing.T, f doorFixture, ep Endpoint, visitors int, extraPins ...[32]byte) (*Listener, string) {
	t.Helper()
	site, err := door.NewSite("", []byte("tlsbridge-test"), "")
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewListener(ListenerConfig{Certificate: f.site, Roots: f.roots, Pins: append([][32]byte{f.pin}, extraPins...), Endpoint: ep, MaxConnections: 1, ReadIdle: time.Minute, Padded: true, Door: &DoorConfig{Site: site, MaxVisitors: visitors}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("door listener did not stop")
		}
	})
	return m, ln.Addr().String()
}

// A device gives its handshake slot back once it has proven itself, so
// connected devices never use up the slots that handshakes and website
// visitors share (devices are bounded by MaxSessions instead).
func TestDoorDevicesDoNotUseVisitorSlots(t *testing.T) {
	f := doorCredentials(t)
	serverEP, _ := makeEndpoint(t)
	m, addr := doorListenerVisitors(t, f, serverEP, 1, sha256.Sum256(f.other.Certificate[0]))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i, cred := range []tls.Certificate{f.client, f.other} {
		ep, _ := makeEndpoint(t)
		w, err := StartClientDoor(ctx, addr, "127.0.0.1", cred, f.sitePool, ep, time.Minute, true)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		waitFor(t, func() bool { return m.Stats().Active == int64(i+1) })
	}
	if got := m.Stats().CapacityRejected; got != 0 {
		t.Fatalf("%d connections refused for capacity while devices were connected", got)
	}
}

func udpBound(t *testing.T) *net.UDPConn {
	t.Helper()
	u, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { u.Close() })
	return u
}

func makeEndpoint(t *testing.T) (Endpoint, *net.UDPConn) {
	t.Helper()
	peer := udpBound(t)
	hold := udpBound(t)
	ep := Endpoint{Local: *hold.LocalAddr().(*net.UDPAddr), Peer: *peer.LocalAddr().(*net.UDPAddr)}
	hold.Close()
	return ep, peer
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("condition did not converge")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestManagedInvalidConfiguration(t *testing.T) {
	f := credentials(t)
	ep, _ := makeEndpoint(t)
	base := ListenerConfig{Certificate: f.server, Roots: f.roots, Pins: [][32]byte{f.pin}, Endpoint: ep, MaxConnections: 8, ReadIdle: time.Minute}
	for _, mut := range []func(*ListenerConfig){func(c *ListenerConfig) { c.MaxConnections = 0 }, func(c *ListenerConfig) { c.MaxConnections = 65 }, func(c *ListenerConfig) { c.ReadIdle = 0 }, func(c *ListenerConfig) { c.Pins = nil }, func(c *ListenerConfig) { c.Pins = append(c.Pins, c.Pins[0]) }, func(c *ListenerConfig) { c.Endpoint.Local.IP = net.IPv4zero }, func(c *ListenerConfig) { c.Endpoint.Peer = c.Endpoint.Local }} {
		cfg := base
		mut(&cfg)
		if _, e := NewListener(cfg); e == nil {
			t.Fatal("invalid config accepted")
		}
	}
}

type atomicInt64 struct{ v atomic.Int64 }

func (a *atomicInt64) add(n int64) { a.v.Add(n) }

func (a *atomicInt64) load() int64 { return a.v.Load() }

func paddedListener(t *testing.T, f fixture, ep Endpoint, padded bool) string {
	t.Helper()
	m, e := NewListener(ListenerConfig{Certificate: f.server, Roots: f.roots, Pins: [][32]byte{f.pin}, Endpoint: ep, MaxConnections: 2, ReadIdle: time.Minute, Padded: padded})
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go m.Serve(ctx, ln)
	t.Cleanup(func() { cancel(); ln.Close() })
	return ln.Addr().String()
}

func TestPaddedCarrierRelaysExactPacketsBothWays(t *testing.T) {
	f := credentials(t)
	serverEP, serverPeer := makeEndpoint(t)
	clientEP, clientPeer := makeEndpoint(t)
	addr := paddedListener(t, f, serverEP, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, err := StartClientMode(ctx, addr, "localhost", f.client, f.roots, clientEP, time.Minute, true)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	buf := make([]byte, MaxPacket+1)
	for _, size := range []int{1, 77, 255, 256, 257, 1280, 1420, MaxPacket} {
		out := bytes.Repeat([]byte{byte(size)}, size)
		out[0] = 0xA5
		if _, err := clientPeer.WriteToUDP(out, &clientEP.Local); err != nil {
			t.Fatal(err)
		}
		serverPeer.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, from, err := serverPeer.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], out) {
			t.Fatalf("client->server size %d: n=%d err=%v", size, n, err)
		}
		back := append([]byte(nil), out...)
		back[0] = 0x5A
		if _, err := serverPeer.WriteToUDP(back, from); err != nil {
			t.Fatal(err)
		}
		clientPeer.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err = clientPeer.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], back) {
			t.Fatalf("server->client size %d: n=%d err=%v", size, n, err)
		}
	}
}

func TestPaddedModeMismatchNeverFallsBack(t *testing.T) {
	f := credentials(t)
	for _, serverPadded := range []bool{false, true} {
		serverEP, _ := makeEndpoint(t)
		clientEP, _ := makeEndpoint(t)
		addr := paddedListener(t, f, serverEP, serverPadded)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		w, err := StartClientMode(ctx, addr, "localhost", f.client, f.roots, clientEP, time.Minute, !serverPadded)
		if err == nil {
			w.Close()
			cancel()
			t.Fatalf("server padded=%v accepted a mismatched client", serverPadded)
		}
		cancel()
	}
}

// countingProxy forwards one TCP connection and counts client->server bytes.
func countingProxy(t *testing.T, target string) (string, func() int64) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var total atomicInt64
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s, err := net.Dial("tcp4", target)
		if err != nil {
			c.Close()
			return
		}
		go func() {
			buf := make([]byte, 65536)
			for {
				n, e := c.Read(buf)
				if n > 0 {
					total.add(int64(n))
					s.Write(buf[:n])
				}
				if e != nil {
					s.Close()
					return
				}
			}
		}()
		go func() {
			buf := make([]byte, 65536)
			for {
				n, e := s.Read(buf)
				if n > 0 {
					c.Write(buf[:n])
				}
				if e != nil {
					c.Close()
					return
				}
			}
		}()
	}()
	return ln.Addr().String(), total.load
}

func wireBytesForTinyPackets(t *testing.T, padded bool) int64 {
	f := credentials(t)
	serverEP, serverPeer := makeEndpoint(t)
	clientEP, clientPeer := makeEndpoint(t)
	addr, sent := countingProxy(t, paddedListener(t, f, serverEP, padded))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, err := StartClientMode(ctx, addr, "localhost", f.client, f.roots, clientEP, time.Minute, padded)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	time.Sleep(50 * time.Millisecond)
	before := sent()
	buf := make([]byte, MaxPacket+1)
	for i := 0; i < 20; i++ {
		clientPeer.WriteToUDP([]byte{byte(i)}, &clientEP.Local)
		serverPeer.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, _, err := serverPeer.ReadFromUDP(buf); err != nil {
			t.Fatal(err)
		}
	}
	return sent() - before
}

func TestPaddedCarrierHidesTinyPacketSizesOnTheWire(t *testing.T) {
	legacy, padded := wireBytesForTinyPackets(t, false), wireBytesForTinyPackets(t, true)
	if padded < 20*PaddedBucket || legacy >= 20*PaddedBucket {
		t.Fatalf("wire bytes legacy=%d padded=%d", legacy, padded)
	}
}

type fixture struct {
	server, client, other tls.Certificate
	roots                 *x509.CertPool
	pin                   [32]byte
	caDER                 []byte
}

func credentials(t testing.TB) fixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := func(serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"localhost"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		d, e := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{d}, PrivateKey: k}
	}
	f := fixture{server: leaf(2, x509.ExtKeyUsageServerAuth), client: leaf(3, x509.ExtKeyUsageClientAuth), other: leaf(4, x509.ExtKeyUsageClientAuth), roots: roots, caDER: der}
	f.pin = sha256.Sum256(f.client.Certificate[0])
	return f
}
