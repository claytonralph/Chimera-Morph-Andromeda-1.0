// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func masqueTestTLS(t *testing.T) (*tls.Config, *tls.Config) {
	c, s := testTLS(t)
	c.NextProtos = []string{MASQUEALPN}
	s.NextProtos = []string{MASQUEALPN}
	return c, s
}

func TestMASQUEParsingAndPolicy(t *testing.T) {
	for _, p := range [][]byte{nil, {}, {0}, {1, 3}, {0xc0, 0}, {0, 3, 4}} {
		b, ok := parseContextDatagram(p)
		if (len(p) > 1 && p[0] == 0) != ok {
			t.Fatalf("context parse %v %v", p, ok)
		}
		if ok && !bytes.Equal(b, p[1:]) {
			t.Fatal("bad payload")
		}
	}
	c, s := masqueTestTLS(t)
	if err := checkMASQUETLS(c, false); err != nil {
		t.Fatal(err)
	}
	if err := checkMASQUETLS(s, true); err != nil {
		t.Fatal(err)
	}
	insecure := c.Clone()
	insecure.InsecureSkipVerify = true
	if checkMASQUETLS(insecure, false) == nil {
		t.Fatal("accepted disabled certificate validation")
	}
}

func TestHTTP3CONNECTUDPRoundTrip(t *testing.T) {
	ct, st := masqueTestTLS(t)
	echo := startEcho(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := ListenMASQUEServerPinned("127.0.0.1:0", echo.LocalAddr().String(), st, fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0])))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() { _ = s.Serve(ctx) }()
	dc, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	c, err := DialMASQUEClient(dc, "127.0.0.1:0", s.Addr().String(), echo.LocalAddr().String(), ct)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { _ = c.Serve(ctx) }()
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	for i := 0; i < 8; i++ {
		msg := []byte{1, 4, 8, 12, byte(i)}
		if _, e := local.WriteToUDP(msg, c.Addr().(*net.UDPAddr)); e != nil {
			t.Fatal(e)
		}
		buf := make([]byte, 100)
		_ = local.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, e := local.ReadFromUDP(buf)
		if e != nil {
			t.Fatalf("http3 packet %d: %v", i, e)
		}
		if !bytes.Equal(msg, buf[:n]) {
			t.Fatalf("payload mismatch %v != %v", buf[:n], msg)
		}
	}
}

func TestMASQUEDeniesOtherUDPTargetsAndWrongIdentity(t *testing.T) {
	ct, st := masqueTestTLS(t)
	echo := startEcho(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, e := ListenMASQUEServerPinned("127.0.0.1:0", echo.LocalAddr().String(), st, fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0])))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	go func() { _ = s.Serve(ctx) }()
	bad := ct.Clone()
	bad.ServerName = "different.example"
	if c, err := DialMASQUEClient(ctx, "127.0.0.1:0", s.Addr().String(), echo.LocalAddr().String(), bad); err == nil {
		c.Close()
		t.Fatal("wrong TLS identity accepted")
	}
	wrongTarget := "127.0.0.1:9999"
	if c, err := DialMASQUEClient(ctx, "127.0.0.1:0", s.Addr().String(), wrongTarget, ct); err == nil {
		c.Close()
		t.Fatal("arbitrary UDP target accepted")
	}
	// Reject requests with a different or absent Capsule-Protocol header.
	q, err := quic.DialAddr(ctx, s.Addr().String(), ct, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer q.CloseWithError(0, "test")
	hc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(q)
	rs, err := hc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{Method: http.MethodConnect, Proto: "connect-udp", URL: &url.URL{Scheme: "https", Host: "chimera.test", Path: targetPath(echo.LocalAddr().(*net.UDPAddr))}, Host: "chimera.test", Header: http.Header{}}
	if err = rs.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	resp, err := rs.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
}
