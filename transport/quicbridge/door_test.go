// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"chimera.dev/door"
	quic "github.com/quic-go/quic-go"
)

type doorQUICFixture struct {
	site     tls.Certificate
	sitePool *x509.CertPool
	device   tls.Certificate
	other    tls.Certificate
	verifier *door.Verifier
	website  http.Handler
}

func doorQUIC(t *testing.T) doorQUICFixture {
	t.Helper()
	der, key, err := door.SelfSigned("web-3.example.net", []net.IP{net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.ParsePKCS8PrivateKey(key)
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	c, _ := testTLS(t)
	c2, _ := testTLS(t)
	dev := c.Certificates[0]
	v, err := door.NewVerifier(c.RootCAs, [][32]byte{sha256.Sum256(dev.Certificate[0])})
	if err != nil {
		t.Fatal(err)
	}
	site, err := door.NewSite("", []byte("quic-test"), "")
	if err != nil {
		t.Fatal(err)
	}
	return doorQUICFixture{site: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, sitePool: pool, device: dev, other: c2.Certificates[0], verifier: v, website: site}
}

func (f doorQUICFixture) clientTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1", RootCAs: f.sitePool, NextProtos: []string{doorALPN}}
}

func TestDoorClientConfigurationIsBrowserLike(t *testing.T) {
	f := doorQUIC(t)
	good := f.clientTLS()
	if err := checkDoorClientTLS(good); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*tls.Config){
		"client certificate": func(c *tls.Config) { c.Certificates = []tls.Certificate{f.device} },
		"skip verify":        func(c *tls.Config) { c.InsecureSkipVerify = true },
		"custom ALPN":        func(c *tls.Config) { c.NextProtos = []string{ALPNLarge} },
		"no trust anchor":    func(c *tls.Config) { c.RootCAs = nil },
	} {
		c := good.Clone()
		mut(c)
		if checkDoorClientTLS(c) == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestDoorHTTP3IsAWebsiteToVisitorsAndATunnelToDevices(t *testing.T) {
	f := doorQUIC(t)
	echo := bigEcho(t)
	s, err := ListenMASQUEServerDoor("127.0.0.1:0", echo.LocalAddr().String(), f.site, f.verifier, f.website, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx) }()
	addr := s.Addr().String()
	status, body, asked := h3Browser(t, addr, f)
	if status != 200 || !strings.Contains(body, "<!DOCTYPE html>") || asked {
		t.Fatalf("visitor: %d asked=%v %q", status, asked, body)
	}
	target := echo.LocalAddr().(*net.UDPAddr)
	if st := connectStatus(t, addr, target, f, func(*quic.Conn) string { return "" }); st != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT without proof: %d", st)
	}
	var recorded string
	connectStatus(t, addr, target, f, func(c *quic.Conn) string { recorded, _ = doorAuthorization(c, f.device); return "" })
	if st := connectStatus(t, addr, target, f, func(*quic.Conn) string { return recorded }); st != http.StatusMethodNotAllowed {
		t.Fatalf("replayed proof: %d", st)
	}
	if st := connectStatus(t, addr, target, f, func(c *quic.Conn) string { a, _ := doorAuthorization(c, f.other); return a }); st != http.StatusMethodNotAllowed {
		t.Fatalf("unadmitted device: %d", st)
	}
	dc, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	c, err := DialMASQUEClientDoor(dc, "127.0.0.1:0", addr, echo.LocalAddr().String(), f.clientTLS(), f.device, true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { _ = c.Serve(ctx) }()
	echoThrough(t, c.Addr(), []int{5, 900, 1400, 3000})
}

func TestDoorRawQUICIsAWebsiteToVisitorsAndATunnelToDevices(t *testing.T) {
	f := doorQUIC(t)
	echo := bigEcho(t)
	s, err := ListenServerDoor("127.0.0.1:0", echo.LocalAddr().String(), f.site, f.verifier, f.website)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx) }()
	addr := s.Addr().String()
	status, body, asked := h3Browser(t, addr, f)
	if status != 200 || !strings.Contains(body, "<!DOCTYPE html>") || asked {
		t.Fatalf("visitor: %d asked=%v %q", status, asked, body)
	}
	dc, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	c, err := DialClientDoor(dc, "127.0.0.1:0", addr, f.clientTLS(), f.device)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { _ = c.Serve(ctx) }()
	// Small packets ride datagrams, large ones streams (both ways), past the
	// website's control stream the device ignores.
	echoThrough(t, c.Addr(), []int{5, 1000, 3000, MaxStreamPacket})
	ec, stop2 := context.WithTimeout(ctx, 2*time.Second)
	defer stop2()
	if _, err := DialClientDoor(ec, "127.0.0.1:0", addr, f.clientTLS(), f.other); err == nil {
		t.Fatal("an unadmitted device was acknowledged")
	}
}
