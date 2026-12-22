// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// h3Browser fetches / over HTTP/3 like a browser or prober, recording
// whether the server asked for a client certificate.
func h3Browser(t *testing.T, addr string, f doorQUICFixture) (status int, body string, asked bool) {
	t.Helper()
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: f.sitePool, ServerName: "127.0.0.1",
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked = true
			return &tls.Certificate{}, nil
		}}}
	defer tr.Close()
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	r, err := c.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if r.TLS == nil || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, f.site.Certificate[0]) {
		t.Fatal("not the website certificate")
	}
	return r.StatusCode, string(b), asked
}

func echoThrough(t *testing.T, entry net.Addr, sizes []int) {
	t.Helper()
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	buf := make([]byte, MaxStreamPacket+1)
	for _, n := range sizes {
		msg := bytes.Repeat([]byte{byte(n)}, n)
		msg[0] = 0x42
		var got []byte
		for try := 0; try < 10 && got == nil; try++ {
			if _, err := local.WriteToUDP(msg, entry.(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			_ = local.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if k, _, err := local.ReadFromUDP(buf); err == nil {
				got = buf[:k]
			}
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("size %d: echo %d bytes", n, len(got))
		}
	}
}

// bigEcho echoes packets of any size up to MaxStreamPacket.
func bigEcho(t *testing.T) *net.UDPConn {
	t.Helper()
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, MaxStreamPacket+1)
		for {
			n, a, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], a)
		}
	}()
	return echo
}

// connectStatus sends a CONNECT-UDP for target with the given Authorization
// (computed on the connection by auth, or a fixed value) and returns the
// response status.
func connectStatus(t *testing.T, addr string, target *net.UDPAddr, f doorQUICFixture, auth func(*quic.Conn) string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, addr, f.clientTLS(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer qc.CloseWithError(0, "")
	hc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	<-hc.ReceivedSettings()
	str, err := hc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u := &url.URL{Scheme: "https", Host: addr, Path: masquePrefix + target.IP.String() + "/" + strconv.Itoa(target.Port) + "/", RawPath: targetPath(target)}
	req := &http.Request{Method: http.MethodConnect, URL: u, Host: u.Host, Proto: "connect-udp", Header: http.Header{"Capsule-Protocol": {"?1"}}}
	req.Header.Set(masqueLargeHeader, masqueCapabilityValue(false))
	if a := auth(qc); a != "" {
		req.Header.Set("Authorization", a)
	}
	if err := str.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	r, err := str.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	return r.StatusCode
}

func startLargeHTTP3Echo(t *testing.T) *net.UDPConn {
	t.Helper()
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, MASQUELargePacket+1)
		for {
			n, addr, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], addr)
		}
	}()
	return echo
}

func startEcho(t *testing.T) *net.UDPConn {
	t.Helper()
	echo, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, 1600)
		for {
			n, a, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], a)
		}
	}()
	return echo
}

func startV1180Pair(t *testing.T) (*MASQUEServer, *MASQUEClient, *net.UDPConn, context.CancelFunc) {
	t.Helper()
	ct, st := masqueTestTLS(t)
	echo := startEcho(t)
	ctx, cancel := context.WithCancel(context.Background())
	fp := fmt.Sprintf("%x", sha256.Sum256(ct.Certificates[0].Certificate[0]))
	s, err := ListenMASQUEServerPinned("127.0.0.1:0", echo.LocalAddr().String(), st, fp)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ctx) }()
	dctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	c, err := DialMASQUEClient(dctx, "127.0.0.1:0", s.Addr().String(), echo.LocalAddr().String(), ct)
	if err != nil {
		cancel()
		s.Close()
		t.Fatal(err)
	}
	go func() { _ = c.Serve(ctx) }()
	t.Cleanup(func() { cancel(); c.Close(); s.Close() })
	return s, c, echo, cancel
}

func v1180Sender(t *testing.T) *net.UDPConn {
	t.Helper()
	s, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func v1180Packet(t *testing.T, s *net.UDPConn, target *net.UDPAddr, message []byte, deadline time.Duration) error {
	t.Helper()
	if _, err := s.WriteToUDP(message, target); err != nil {
		return err
	}
	b := make([]byte, 1200)
	_ = s.SetReadDeadline(time.Now().Add(deadline))
	n, _, err := s.ReadFromUDP(b)
	if err != nil {
		return err
	}
	if !bytes.Equal(b[:n], message) {
		return fmt.Errorf("got %x wanted %x", b[:n], message)
	}
	return nil
}

func mustResolveV1180(t *testing.T, raw string) *net.UDPAddr {
	t.Helper()
	a, err := net.ResolveUDPAddr("udp", raw)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestV11118HybridStreamAndDatagramRoundTrip(t *testing.T) {
	clientTLS, serverTLS := testTLS(t)
	clientTLS.NextProtos = []string{ALPNLarge}
	serverTLS.NextProtos = []string{ALPNLarge}
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		b := make([]byte, MaxStreamPacket+1)
		for {
			n, from, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], from)
		}
	}()
	srv, err := ListenServerPinned("127.0.0.1:0", echo.LocalAddr().String(), serverTLS, fmt.Sprintf("%x", sha256.Sum256(clientTLS.Certificates[0].Certificate[0])))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve(ctx) }()
	dialCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	client, err := DialClient(dialCtx, "127.0.0.1:0", srv.Addr().String(), clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() { _ = client.Serve(ctx) }()
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	for _, size := range []int{1, 850, 1100, 1101, 1500, 2048, 4096, 1600, 15} {
		p := bytes.Repeat([]byte{byte(size % 251)}, size)
		if _, err := sender.WriteToUDP(p, client.Addr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, MaxStreamPacket+1)
		_ = sender.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := sender.ReadFromUDP(got)
		if err != nil {
			t.Fatalf("packet %d: %v", size, err)
		}
		if !bytes.Equal(got[:n], p) {
			t.Fatalf("packet %d mismatch len %d", size, n)
		}
	}
	_, _ = sender.WriteToUDP(make([]byte, MaxStreamPacket+1), client.Addr().(*net.UDPAddr))
	got := make([]byte, MaxStreamPacket+1)
	_ = sender.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
	if n, _, err := sender.ReadFromUDP(got); err == nil {
		t.Fatalf("over-cap packet delivered: %d", n)
	}
	if client.OversizeDrops() == 0 {
		t.Fatal("over-cap packet not counted")
	}
	// A malicious, authenticated v2 peer can bypass the local UDP intake.
	// An over-cap QUIC stream must be discarded without wedging the session.
	bad, err := client.conn.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The receiver may cancel the over-cap stream before the write or the
	// close completes; that is the behaviour under test, not a failure.
	_, _ = bad.Write(make([]byte, MaxStreamPacket+1))
	_ = bad.Close()
	// Follow with a valid frame to assert that the receiver continues.
	probe := []byte("safe-after-malformed-stream")
	if _, err := sender.WriteToUDP(probe, client.Addr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	_ = sender.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := sender.ReadFromUDP(got)
	if err != nil || !bytes.Equal(got[:n], probe) {
		t.Fatalf("malformed stream wedged connection: %q %v", got[:n], err)
	}
}

func TestV11118SeparateALPNPreventsSilentMixedVersion(t *testing.T) {
	clientTLS, serverTLS := testTLS(t)
	clientTLS.NextProtos = []string{ALPNLarge}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	srv, err := ListenServerPinned("127.0.0.1:0", "127.0.0.1:51820", serverTLS, fmt.Sprintf("%x", sha256.Sum256(clientTLS.Certificates[0].Certificate[0])))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve(ctx) }()
	cl, err := DialClient(ctx, "127.0.0.1:0", srv.Addr().String(), clientTLS)
	if err == nil {
		_ = cl.Close()
		t.Fatal("mixed ALPN peers connected")
	}
}
