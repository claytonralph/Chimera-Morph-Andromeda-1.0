// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"chimera.dev/door"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
)

// chromeQUICJA4 is Chrome's QUIC fingerprint (FoxIO's JA4 reference list).
const chromeQUICJA4 = "q13d0312h3_55b375c5d22e_178839b6cec1"

func greaseValue(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// quicJA4 is the JA4 of a QUIC ClientHello: whether it has an SNI, its
// cipher suites, extension IDs (in order), signature algorithms, ALPN.
func quicJA4(sni bool, ciphers, exts, sigs []uint16, alpn string) string {
	var cs, es, ss []string
	for _, c := range ciphers {
		if !greaseValue(c) {
			cs = append(cs, fmt.Sprintf("%04x", c))
		}
	}
	count := 0
	for _, e := range exts {
		if greaseValue(e) {
			continue
		}
		count++
		if e != 0x0000 && e != 0x0010 {
			es = append(es, fmt.Sprintf("%04x", e))
		}
	}
	for _, s := range sigs {
		ss = append(ss, fmt.Sprintf("%04x", s))
	}
	sort.Strings(cs)
	sort.Strings(es)
	d := "i"
	if sni {
		d = "d"
	}
	a := "00"
	if alpn != "" {
		a = alpn[:1] + alpn[len(alpn)-1:]
	}
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:])[:12] }
	return fmt.Sprintf("q13%s%02d%02d%s_%s_%s", d, len(cs), count, a, hash(strings.Join(cs, ",")), hash(strings.Join(es, ",")+"_"+strings.Join(ss, ",")))
}

type parsedHello struct {
	ciphers, exts, sigs, groups, shares, versions []uint16
	body                                          map[uint16][]byte
	alpn                                          string
}

func parseHello(t *testing.T, msg []byte) parsedHello {
	t.Helper()
	if len(msg) < 4 || msg[0] != 1 || int(msg[1])<<16|int(msg[2])<<8|int(msg[3]) != len(msg)-4 {
		t.Fatal("not one whole ClientHello")
	}
	r := msg[4+34:]
	r = r[1+int(r[0]):]
	n := int(binary.BigEndian.Uint16(r))
	h := parsedHello{body: map[uint16][]byte{}}
	for i := 0; i < n; i += 2 {
		h.ciphers = append(h.ciphers, binary.BigEndian.Uint16(r[2+i:]))
	}
	r = r[2+n:]
	r = r[1+int(r[0]):]
	ext := r[2 : 2+int(binary.BigEndian.Uint16(r))]
	u16s := func(b []byte) (out []uint16) {
		for i := 0; i+1 < len(b); i += 2 {
			out = append(out, binary.BigEndian.Uint16(b[i:]))
		}
		return out
	}
	for len(ext) >= 4 {
		typ, l := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		body := ext[4 : 4+l]
		ext = ext[4+l:]
		h.exts = append(h.exts, typ)
		h.body[typ] = body
		switch typ {
		case 0x000d:
			h.sigs = u16s(body[2:])
		case 0x000a:
			h.groups = u16s(body[2:])
		case 0x002b:
			h.versions = u16s(body[1:])
		case 0x0010:
			h.alpn = string(body[3 : 3+int(body[2])])
		case 0x0033:
			for s := body[2:]; len(s) >= 4; {
				h.shares = append(h.shares, binary.BigEndian.Uint16(s))
				s = s[4+int(binary.BigEndian.Uint16(s[2:])):]
			}
		}
	}
	return h
}

// browserClientHello is the ClientHello a device's QUIC carrier would send.
func browserClientHello(t *testing.T, serverName string, params []byte) []byte {
	t.Helper()
	b, err := newBrowserTLS(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: serverName, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}}, params)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ev := b.NextEvent()
	if ev.Kind != tls.QUICWriteData || ev.Level != tls.QUICEncryptionLevelInitial {
		t.Fatalf("first event: %+v", ev)
	}
	return append([]byte{}, ev.Data...)
}

// A device's QUIC ClientHello is Chrome's: its JA4, its extensions, groups,
// key shares and versions, and no GREASE except the ECH offer.
func TestBrowserQUICHelloIsChromes(t *testing.T) {
	params := quicvarint.Append(quicvarint.Append(quicvarint.Append(nil, 0x01), 4), 30000) // max_idle_timeout
	h := parseHello(t, browserClientHello(t, "www.example.org", params))
	if got := quicJA4(h.body[0] != nil, h.ciphers, h.exts, h.sigs, h.alpn); got != chromeQUICJA4 {
		t.Fatalf("JA4 %s, want Chrome's %s", got, chromeQUICJA4)
	}
	want := []uint16{0x0000, 0x000a, 0x000d, 0x0010, 0x001b, 0x002b, 0x002d, 0x0033, 0x0039, 0x44cd, 0xca34, 0xfe0d}
	got := slices.Clone(h.exts)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("extensions %04x, want %04x", got, want)
	}
	for _, v := range slices.Concat(h.ciphers, h.exts, h.groups, h.shares, h.versions) {
		if greaseValue(v) {
			t.Fatalf("GREASE value %04x; Chrome's QUIC hello has none", v)
		}
	}
	if !slices.Equal(h.groups, []uint16{0x11ec, 0x001d, 0x0017, 0x0018}) || !slices.Equal(h.shares, []uint16{0x11ec, 0x001d}) {
		t.Fatalf("groups %04x, key shares %04x", h.groups, h.shares)
	}
	if !slices.Equal(h.versions, []uint16{0x0304}) || h.alpn != "h3" || !slices.Equal(h.body[0xca34], []byte{0, 0}) {
		t.Fatalf("versions %04x, ALPN %q, trust anchors %x", h.versions, h.alpn, h.body[0xca34])
	}
	if !slices.Equal(h.body[0x001b], []byte{2, 0, 2}) || !strings.Contains(string(h.body[0x44cd]), "h3") {
		t.Fatalf("certificate compression %x, ALPS %x", h.body[0x001b], h.body[0x44cd])
	}
	if !containsParam(h.body[0x0039], params) {
		t.Fatal("quic-go's transport parameters missing")
	}
	// Like Chrome, an IP address gets no SNI.
	ip := parseHello(t, browserClientHello(t, "192.0.2.7", params))
	if ip.body[0] != nil || !strings.HasPrefix(quicJA4(false, ip.ciphers, ip.exts, ip.sigs, ip.alpn), "q13i0311h3_") {
		t.Fatal("an IP address must not be sent as the SNI")
	}
}

// Chrome permutes its extensions; so does a device.
func TestBrowserQUICHelloOrderVaries(t *testing.T) {
	first := parseHello(t, browserClientHello(t, "www.example.org", nil)).exts
	for range 20 {
		if !slices.Equal(first, parseHello(t, browserClientHello(t, "www.example.org", nil)).exts) {
			return
		}
	}
	t.Fatal("extension order never changed")
}

func splitParams(t *testing.T, b []byte) map[uint64][]byte {
	t.Helper()
	out := map[uint64][]byte{}
	for len(b) > 0 {
		id, n, err := quicvarint.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		l, m, err := quicvarint.Parse(b[n:])
		if err != nil || uint64(len(b)-n-m) < l {
			t.Fatal("bad transport parameter")
		}
		out[id] = b[n+m : n+m+int(l)]
		b = b[n+m+int(l):]
	}
	return out
}

func containsParam(ext, params []byte) bool {
	return len(params) == 0 || strings.Contains(string(ext), string(params))
}

// The transport parameters keep quic-go's values and gain one GREASE
// parameter; parameters that do not parse pass through unchanged.
func TestBrowserTransportParameters(t *testing.T) {
	var in []byte
	for id := uint64(0); id < 6; id++ {
		in = quicvarint.Append(quicvarint.Append(in, id), 2)
		in = append(in, byte(id), 0xee)
	}
	orig := splitParams(t, in)
	for range 10 {
		out := splitParams(t, browserTransportParameters(in))
		if len(out) != len(orig)+1 {
			t.Fatalf("%d parameters, want %d", len(out), len(orig)+1)
		}
		for id, v := range out {
			if want, ok := orig[id]; ok {
				if !slices.Equal(v, want) {
					t.Fatalf("parameter %d changed", id)
				}
			} else if id%31 != 27 || len(v) > 15 {
				t.Fatalf("extra parameter %d is not GREASE", id)
			}
		}
	}
	bad := []byte{0x01, 0x09, 0x00}
	if got := browserTransportParameters(bad); !slices.Equal(got, bad) {
		t.Fatal("unparsable parameters were rewritten")
	}
}

// recordingConn keeps a copy of the first datagram a server receives.
type recordingConn struct {
	net.PacketConn
	once  sync.Once
	first chan []byte
}

func (c *recordingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.once.Do(func() { c.first <- append([]byte{}, p[:n]...) })
	}
	return n, a, err
}

// On the wire, as a server sees it: a dial with the browser hello has
// Chrome's JA4, a 1250-byte first datagram and an 8-byte destination
// connection ID, and the door exporter works; a plain dial keeps Go's.
func TestBrowserDialIsChromesOnTheWire(t *testing.T) {
	der, key, err := door.SelfSigned("www.example.org", []net.IP{net.IPv4(127, 0, 0, 1)})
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
	for _, browser := range []bool{true, false} {
		hellos := make(chan *tls.ClientHelloInfo, 1)
		server := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
		server.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case hellos <- chi:
			default:
			}
			return nil, nil
		}
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rec := &recordingConn{PacketConn: udp, first: make(chan []byte, 1)}
		tr := &quic.Transport{Conn: rec}
		ln, err := tr.Listen(server, &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		accepted := make(chan *quic.Conn, 1)
		go func() {
			if c, err := ln.Accept(ctx); err == nil {
				accepted <- c
			}
		}()
		client := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "www.example.org", RootCAs: pool, NextProtos: []string{"h3"}}
		dial := quic.DialAddr
		if browser {
			dial = dialBrowser
		}
		conn, err := dial(ctx, udp.LocalAddr().String(), client, &quic.Config{})
		if err != nil {
			t.Fatal(browser, err)
		}
		chi, first := <-hellos, <-rec.first
		got := quicJA4(chi.ServerName != "", chi.CipherSuites, chi.Extensions, sigSchemes(chi.SignatureSchemes), "h3")
		dcid := int(first[5])
		if browser != (got == chromeQUICJA4) {
			t.Fatalf("browser=%v: JA4 %s", browser, got)
		}
		if browser && (len(first) != browserInitialPacketSize || dcid != browserConnectionIDLength) {
			t.Fatalf("first datagram %d bytes, destination ID %d bytes", len(first), dcid)
		}
		ekm, err := connExporter(conn)
		if err != nil {
			t.Fatal(err)
		}
		sc := <-accepted
		want, err := door.Exporter(sc.ConnectionState().TLS)
		if err != nil || !slices.Equal(ekm, want) {
			t.Fatalf("browser=%v: exporters differ (%v)", browser, err)
		}
		_ = conn.CloseWithError(0, "")
		_ = sc.CloseWithError(0, "")
		cancel()
		_ = ln.Close()
		_ = tr.Close()
		_ = udp.Close()
	}
}

func sigSchemes(s []tls.SignatureScheme) []uint16 {
	out := make([]uint16, len(s))
	for i, v := range s {
		out[i] = uint16(v)
	}
	return out
}

// Settings the browser handshake cannot honour are refused, not dropped.
func TestBrowserConfigRefusesWhatItCannotCarry(t *testing.T) {
	for _, c := range []*tls.Config{
		nil,
		{ClientSessionCache: tls.NewLRUClientSessionCache(1)},
		{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return nil, nil }},
		{MaxVersion: tls.VersionTLS12},
	} {
		if _, err := browserConfig(c); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
	u, err := browserConfig(&tls.Config{ServerName: "a", NextProtos: []string{"h3"}, Certificates: []tls.Certificate{{Certificate: [][]byte{{1}}}}})
	if err != nil || u.ServerName != "a" || len(u.Certificates) != 1 || u.Certificates[0].SupportedSignatureAlgorithms != nil || u.MinVersion != utls.VersionTLS13 {
		t.Fatalf("converted %+v, %v", u, err)
	}
}

// Both door carriers dial with the browser hello.
func TestDoorCarriersUseTheBrowserHello(t *testing.T) {
	f := doorQUIC(t)
	echo := bigEcho(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, err := ListenServerDoor("127.0.0.1:0", echo.LocalAddr().String(), f.site, f.verifier, f.website)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = raw.Serve(ctx) }()
	h3, err := ListenMASQUEServerDoor("127.0.0.1:0", echo.LocalAddr().String(), f.site, f.verifier, f.website, true)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h3.Serve(ctx) }()
	dc, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	c, err := DialClientDoor(dc, "127.0.0.1:0", raw.Addr().String(), f.clientTLS(), f.device)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m, err := DialMASQUEClientDoor(dc, "127.0.0.1:0", h3.Addr().String(), echo.LocalAddr().String(), f.clientTLS(), f.device, true)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, conn := range []*quic.Conn{c.conn, m.conn} {
		if _, ok := browserExporters.Load(conn); !ok {
			t.Fatal("door carrier dialed with Go's handshake")
		}
	}
}
