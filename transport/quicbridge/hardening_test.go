// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestV1186RawSenderRebindAndCounting(t *testing.T) {
	c := &Client{}
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
	b := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12346}
	now := time.Now()
	if !c.acceptSenderLocked(a, now) {
		t.Fatal("initial sender rejected")
	}
	if c.acceptSenderLocked(b, now.Add(time.Second)) {
		t.Fatal("active sender was hijacked")
	}
	if !c.acceptSenderLocked(b, now.Add(3*time.Second)) {
		t.Fatal("inactive sender could not rebind")
	}
	if c.lastLocal.Port != b.Port {
		t.Fatal("rebind was not saved")
	}
}

func TestV1186MASQUEReconnectBackoffAndCertificateRotation(t *testing.T) {
	if masqueConnectTimeout <= 8*time.Second {
		t.Fatal("CONNECT deadline does not exceed QUIC handshake idle")
	}
	if !masquePermanentError(fmt.Errorf("connect: %w", ErrMASQUEUnauthorized)) {
		t.Fatal("403 treated as transient")
	}
	if masquePermanentError(errors.New("timeout")) {
		t.Fatal("timeout treated as permanent")
	}
	delay := masqueMinBackoff
	for i := 0; i < 30; i++ {
		delay = masqueNextBackoff(delay)
	}
	if delay != masqueMaxBackoff {
		t.Fatalf("backoff cap %v expected %v", delay, masqueMaxBackoff)
	}
	if got := masqueRetryDelay(delay); got < delay || got > delay+delay/5 {
		t.Fatalf("bad jitter %v", got)
	}
	ct, _ := masqueTestTLS(t)
	sha := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	pins, err := parsePins(strings.Repeat("f", 64) + "," + sha)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(ct.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !permittedCertificate([]*x509.Certificate{leaf}, pins) {
		t.Fatal("rotating client certificate not permitted")
	}
}

func TestV1186ExplicitLocalSenderPinning(t *testing.T) {
	one := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43210}
	other := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43211}
	raw := &Client{}
	if err := raw.PinLocalSender("127.0.0.1:43210"); err != nil {
		t.Fatal(err)
	}
	if raw.acceptSenderLocked(other, time.Now()) {
		t.Fatal("raw QUIC accepted unexpected sender")
	}
	if !raw.acceptSenderLocked(one, time.Now()) {
		t.Fatal("raw QUIC rejected configured sender")
	}
	if err := raw.PinLocalSender("127.0.0.1:0"); err == nil {
		t.Fatal("raw QUIC accepted wildcard sender port")
	}
	h3 := &MASQUEClient{}
	if err := h3.PinLocalSender("127.0.0.1:43210"); err != nil {
		t.Fatal(err)
	}
	if h3.acceptSenderLocked(other, time.Now().Add(time.Hour)) {
		t.Fatal("MASQUE allowed unexpected sender after idle")
	}
	if !h3.acceptSenderLocked(one, time.Now()) {
		t.Fatal("MASQUE rejected configured sender")
	}
}

func TestV1186RawQUICPinsAreMandatory(t *testing.T) {
	ct, st := testTLS(t)
	if _, err := ListenServer("127.0.0.1:0", "127.0.0.1:51820", st); err == nil {
		t.Fatal("unrestricted CA-wide server was allowed")
	}
	if _, err := ListenServerPinned("127.0.0.1:0", "127.0.0.1:51820", st, ""); err == nil {
		t.Fatal("empty pin permitted")
	}
	good := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	if _, err := parsePins(good + "," + good); err == nil {
		t.Fatal("duplicate pin permitted")
	}
	if _, err := parsePins(strings.Repeat("f", 64) + "," + good); err != nil {
		t.Fatal("rotation allowlist rejected:", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	server, err := ListenServerPinned("127.0.0.1:0", echo.LocalAddr().String(), st, strings.Repeat("f", 64))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() { _ = server.Serve(ctx) }()
	client, err := DialClient(ctx, "127.0.0.1:0", server.Addr().String(), ct)
	if err != nil {
		return
	} // QUIC may reject during the initial handshake.
	defer client.Close()
	go func() { _ = client.Serve(ctx) }()
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	for i := 0; i < 3; i++ {
		_, _ = local.WriteToUDP([]byte("unauthorized"), client.Addr().(*net.UDPAddr))
		time.Sleep(100 * time.Millisecond)
	}
	_ = echo.SetReadDeadline(time.Now().Add(750 * time.Millisecond))
	var buf [64]byte
	if n, _, e := echo.ReadFromUDP(buf[:]); e == nil {
		t.Fatalf("unauthorized QUIC delivered %d bytes to backend", n)
	}

}

func TestV1186NoApplicationStreamsAndCrossPlatformRefusal(t *testing.T) {
	cfg := quicOptions()
	if cfg.MaxIncomingStreams >= 0 || cfg.MaxIncomingUniStreams >= 0 {
		t.Fatalf("QUIC streams unexpectedly allowed: %+v", cfg)
	}
	if !isUDPRefused(fmt.Errorf("wrapped: %w", syscall.Errno(10061))) {
		t.Fatal("Windows WSAECONNREFUSED not recognized")
	}
	if !isUDPRefused(&net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}) {
		t.Fatal("Unix ECONNREFUSED not recognized")
	}
	if isUDPRefused(errors.New("unrelated")) {
		t.Fatal("unrelated error classified as refused")
	}
}

func TestV1186QUICReconnectPreservesLoopbackPort(t *testing.T) {
	ct, st := testTLS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 1500)
		for {
			n, a, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], a)
		}
	}()
	pin := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	var edgeCtx context.Context
	var edgeCancel context.CancelFunc
	launch := func(listen string) *Server {
		edgeCtx, edgeCancel = context.WithCancel(ctx)
		srv, e := ListenServerPinned(listen, echo.LocalAddr().String(), st, pin)
		if e != nil {
			t.Fatal(e)
		}
		go func() { _ = srv.Serve(edgeCtx) }()
		return srv
	}
	srv := launch("127.0.0.1:0")
	client, err := DialClient(ctx, "127.0.0.1:0", srv.Addr().String(), ct)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	clientAddr := client.Addr().(*net.UDPAddr)
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	go func() { _ = client.Serve(ctx) }()
	send := func(msg []byte) error {
		if _, e := local.WriteToUDP(msg, clientAddr); e != nil {
			return e
		}
		buf := make([]byte, 128)
		_ = local.SetReadDeadline(time.Now().Add(650 * time.Millisecond))
		n, _, e := local.ReadFromUDP(buf)
		if e != nil {
			return e
		}
		if !bytes.Equal(buf[:n], msg) {
			return fmt.Errorf("mismatch")
		}
		return nil
	}
	if err := send([]byte("up")); err != nil {
		t.Fatal(err)
	}
	addr := srv.Addr().String()
	edgeCancel()
	_ = srv.Close()
	time.Sleep(300 * time.Millisecond)
	srv2 := launch(addr)
	defer edgeCancel()
	defer srv2.Close()
	until := time.Now().Add(11 * time.Second)
	for {
		if err := send([]byte("back")); err == nil {
			break
		} else if time.Now().After(until) {
			t.Fatal("client did not recover after QUIC server restart:", err, client.LastError())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if client.Addr().String() != clientAddr.String() {
		t.Fatal("local UDP port changed during reconnect")
	}
}
