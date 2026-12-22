// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"
)

func testTLS(t testing.TB) (*tls.Config, *tls.Config) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	makePair := func(serial int64, server bool) tls.Certificate {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "chimera-test"}, DNSNames: []string{"chimera.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, e := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	client := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "chimera.test", NextProtos: []string{ALPN}, RootCAs: pool, Certificates: []tls.Certificate{makePair(2, false)}}
	server := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{makePair(3, true)}}
	return client, server
}

func TestTLSAndEndpointPolicy(t *testing.T) {
	c, s := testTLS(t)
	if err := checkTLS(c, false); err != nil {
		t.Fatal(err)
	}
	if err := checkTLS(s, true); err != nil {
		t.Fatal(err)
	}
	copyC := c.Clone()
	copyC.InsecureSkipVerify = true
	if err := checkTLS(copyC, false); err == nil {
		t.Fatal("insecure certificate bypass accepted")
	}
	if _, err := loopbackAddress("0.0.0.0:51820"); err == nil {
		t.Fatal("wildcard loopback accepted")
	}
	if _, err := loopbackAddress("192.0.2.3:51820"); err == nil {
		t.Fatal("external forward accepted")
	}
}

func TestEncryptedQUICDatagramRoundTrip(t *testing.T) {
	clientTLS, serverTLS := testTLS(t)
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, e := echo.ReadFromUDP(buf)
			if e != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], a)
		}
	}()
	server, err := ListenServerPinned("127.0.0.1:0", echo.LocalAddr().String(), serverTLS, fmt.Sprintf("%x", sha256.Sum256(clientTLS.Certificates[0].Certificate[0])))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Serve(ctx) }()
	dlctx, cancelDial := context.WithTimeout(ctx, 5*time.Second)
	defer cancelDial()
	client, err := DialClient(dlctx, "127.0.0.1:0", server.Addr().String(), clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() { _ = client.Serve(ctx) }()
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	for i := 0; i < 6; i++ {
		msg := []byte{1, 2, 3, 4, byte(i)}
		if _, err = local.WriteToUDP(msg, client.Addr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 100)
		_ = local.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, e := local.ReadFromUDP(buf)
		if e != nil {
			t.Fatal(e)
		}
		if string(buf[:n]) != string(msg) {
			t.Fatalf("data mismatch: %v", buf[:n])
		}
	}
}

func TestWrongServerIdentityFails(t *testing.T) {
	clientTLS, serverTLS := testTLS(t)
	c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	server, err := ListenServerPinned("127.0.0.1:0", "127.0.0.1:51820", serverTLS, fmt.Sprintf("%x", sha256.Sum256(clientTLS.Certificates[0].Certificate[0])))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Serve(c) }()
	broken := clientTLS.Clone()
	broken.ServerName = "wrong.server.example"
	got, err := DialClient(c, "127.0.0.1:0", server.Addr().String(), broken)
	if err == nil {
		got.Close()
		t.Fatal("server identity mismatch was accepted")
	}
}

func TestPacketSizeAndLocalSenderPinning(t *testing.T) {
	clientTLS, serverTLS := testTLS(t)
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], addr)
		}
	}()
	server, err := ListenServerPinned("127.0.0.1:0", echo.LocalAddr().String(), serverTLS, fmt.Sprintf("%x", sha256.Sum256(clientTLS.Certificates[0].Certificate[0])))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Serve(ctx) }()
	dc, dcancel := context.WithTimeout(ctx, 3*time.Second)
	defer dcancel()
	client, err := DialClient(dc, "127.0.0.1:0", server.Addr().String(), clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() { _ = client.Serve(ctx) }()
	sender1, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender1.Close()
	sender2, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender2.Close()
	target := client.Addr().(*net.UDPAddr)
	send := func(udp *net.UDPConn, p []byte) {
		if _, e := udp.WriteToUDP(p, target); e != nil {
			t.Fatal(e)
		}
	}
	receive := func(udp *net.UDPConn, timeout time.Duration) ([]byte, error) {
		buf := make([]byte, 1400)
		_ = udp.SetReadDeadline(time.Now().Add(timeout))
		n, _, e := udp.ReadFromUDP(buf)
		return buf[:n], e
	}
	send(sender1, []byte("allowed"))
	if p, e := receive(sender1, 2*time.Second); e != nil || string(p) != "allowed" {
		t.Fatalf("initial sender broken: %q %v", p, e)
	}
	send(sender2, []byte("unwanted"))
	if p, e := receive(sender2, 300*time.Millisecond); e == nil {
		t.Fatalf("second local sender hijacked path: %q", p)
	}
	send(sender1, []byte("still allowed"))
	if p, e := receive(sender1, 2*time.Second); e != nil || string(p) != "still allowed" {
		t.Fatalf("existing sender failed: %q %v", p, e)
	}
	send(sender1, make([]byte, MaxWirePacket+1))
	if p, e := receive(sender1, 300*time.Millisecond); e == nil {
		t.Fatalf("oversized datagram forwarded: %d", len(p))
	}
}
