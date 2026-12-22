// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
// A restricted RFC 9298 CONNECT-UDP tunnel over genuine HTTP/3.
// The proxy intentionally allows only one fixed local WireGuard UDP target.
package quicbridge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"chimera.dev/door"
	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const MASQUEALPN = http3.NextProtoH3
const masquePrefix = "/.well-known/masque/udp/"

// Restricted companion heartbeat frames travel in HTTP Datagram context 0.
// They are reserved control payloads, not authenticated WireGuard data.
// Collision with arbitrary Morph/junk traffic is negligible, not impossible.
const masqueHeartbeatPing = "CHIMERA_H3_PING_V1"
const masqueHeartbeatPong = "CHIMERA_H3_PONG_V1"
const masqueHeartbeatEvery = 2 * time.Second
const masqueHeartbeatDeadline = 8 * time.Second
const masqueSenderIdle = 2 * time.Second
const masqueConnectTimeout = 12 * time.Second
const masqueMaxReconnectAttempts = 10
const masqueMinBackoff = 400 * time.Millisecond
const masqueMaxBackoff = 8 * time.Second

var ErrMASQUEUnauthorized = errors.New("HTTP/3 CONNECT rejected by peer policy or identity verification")

const masqueMaxPerIdentity = 4

func checkMASQUETLS(c *tls.Config, server bool) error {
	if c == nil || c.MinVersion < tls.VersionTLS13 || len(c.NextProtos) != 1 || c.NextProtos[0] != MASQUEALPN {
		return errors.New("HTTP/3 requires TLS 1.3 with h3 ALPN")
	}
	if !server && (c.InsecureSkipVerify || c.ServerName == "" || c.RootCAs == nil || len(c.Certificates) == 0) {
		return errors.New("HTTP/3 client requires verified server name, CA and client certificate")
	}
	if server && (len(c.Certificates) == 0 || c.ClientAuth != tls.RequireAndVerifyClientCert || c.ClientCAs == nil) {
		return errors.New("HTTP/3 server requires mutual certificate authentication")
	}
	return nil
}

func targetPath(a *net.UDPAddr) string {
	return masquePrefix + strings.ReplaceAll(url.PathEscape(a.IP.String()), ":", "%3A") + "/" + strconv.Itoa(a.Port) + "/"
}

func parseContextDatagram(p []byte) ([]byte, bool) {
	// RFC 9298 Context ID = 0 is the one-byte QUIC varint 0x00.
	// Other IDs are unsupported in this restricted transport.
	if len(p) < 2 || p[0] != 0 || len(p)-1 > MaxWirePacket {
		return nil, false
	}
	return p[1:], true
}

func makeContextDatagram(p []byte) []byte {
	b := make([]byte, 1, len(p)+1)
	return append(b, p...)
}

// MASQUEServer is an HTTP/3 CONNECT-UDP endpoint bound to one fixed,
// loopback-only Chimera UDP destination. It is not an arbitrary UDP proxy.
type MASQUEServer struct {
	server           *http3.Server
	socket           net.PacketConn
	target           *net.UDPAddr
	mu               sync.Mutex
	active           int
	activeByIdentity map[[32]byte]int
	largePackets     bool // require matching authenticated CONNECT negotiation
	adaptivePackets  bool // v3 MTU-adaptive authenticated CONNECT negotiation
	allowedClients   [][32]byte
	oversizeDrops    atomic.Uint64
	rxStats          masqueRXCounters
	txStats          masqueTXCounters
	// Door mode (door.go): devices prove themselves in the CONNECT request,
	// every other request is answered by the website.
	door *door.Verifier
	site http.Handler
}

func ListenMASQUEServerPinnedMode(listenAddr, targetAddr string, tlsConf *tls.Config, clientSHA256 string, large bool) (*MASQUEServer, error) {
	return ListenMASQUEServerPinnedAdaptive(listenAddr, targetAddr, tlsConf, clientSHA256, large, false)
}

// ListenMASQUEServerPinnedAdaptive enables v3 only when both peers explicitly opt in.
func ListenMASQUEServerPinnedAdaptive(listenAddr, targetAddr string, tlsConf *tls.Config, clientSHA256 string, large, adaptive bool) (*MASQUEServer, error) {
	if adaptive && large {
		return nil, errors.New("v2 and v3 HTTP/3 packet modes cannot both be enabled")
	}
	pins, err := parsePins(clientSHA256)
	if err != nil {
		return nil, err
	}
	if err := checkMASQUETLS(tlsConf, true); err != nil {
		return nil, err
	}
	target, err := loopbackAddress(targetAddr)
	if err != nil {
		return nil, err
	}
	socket, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	s := &MASQUEServer{socket: socket, target: target, largePackets: large || adaptive, adaptivePackets: adaptive, allowedClients: pins, activeByIdentity: make(map[[32]byte]int)}
	secureTLS := tlsConf.Clone()
	priorVerify := secureTLS.VerifyConnection
	secureTLS.VerifyConnection = func(cs tls.ConnectionState) error {
		if priorVerify != nil {
			if err := priorVerify(cs); err != nil {
				return err
			}
		}
		if !permittedCertificate(cs.PeerCertificates, pins) {
			return ErrMASQUEUnauthorized
		}
		return nil
	}
	s.server = &http3.Server{
		TLSConfig:       secureTLS,
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 2 * time.Second, MaxIdleTimeout: 9 * time.Second, HandshakeIdleTimeout: 8 * time.Second},
		Handler:         http.HandlerFunc(s.handle),
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			return context.WithValue(ctx, masqueConnKey{}, conn)
		},
	}
	return s, nil
}

func (s *MASQUEServer) OversizeDrops() uint64 { return s.oversizeDrops.Load() }
func (s *MASQUEServer) Close() error {
	_ = s.server.Close()
	return s.socket.Close()
}
func (s *MASQUEServer) Serve(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-done:
		}
	}()
	defer close(done)
	err := s.server.Serve(s.socket)
	if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *MASQUEServer) handle(w http.ResponseWriter, r *http.Request) {
	if s.door != nil {
		leaf, fingerprint, ok := s.doorDevice(r)
		if !ok {
			s.site.ServeHTTP(w, r)
			return
		}
		s.serveTunnel(w, r, leaf, fingerprint)
		return
	}
	// Support ordinary HTTP/3 only for health checks, but make no claims of
	// website impersonation or traffic camouflage.
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
		return
	}
	if !s.tunnelRequest(r) {
		http.Error(w, "unsupported CONNECT-UDP target", http.StatusForbidden)
		return
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "client certificate required", http.StatusUnauthorized)
		return
	}
	fingerprint := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	if !permittedCertificate(r.TLS.PeerCertificates, s.allowedClients) || time.Now().After(r.TLS.PeerCertificates[0].NotAfter) {
		http.Error(w, "client identity not permitted", http.StatusForbidden)
		return
	}
	s.serveTunnel(w, r, r.TLS.PeerCertificates[0], fingerprint)
}

// tunnelRequest reports whether r is the CONNECT-UDP request this server
// carries: the fixed target, capsules, and the agreed packet mode.
func (s *MASQUEServer) tunnelRequest(r *http.Request) bool {
	return r.Method == http.MethodConnect && r.Proto == "connect-udp" && r.URL.EscapedPath() == targetPath(s.target) && r.URL.RawQuery == "" && r.Header.Get("Capsule-Protocol") == "?1" && masqueCapabilityMatchesMode(r.Header, s.largePackets, s.adaptivePackets)
}

// serveTunnel runs an admitted CONNECT-UDP session for the device leaf.
func (s *MASQUEServer) serveTunnel(w http.ResponseWriter, r *http.Request, leaf *x509.Certificate, fingerprint [32]byte) {
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "HTTP/3 stream required", http.StatusInternalServerError)
		return
	}
	conn, ok := r.Context().Value(masqueConnKey{}).(*quic.Conn)
	if !ok || conn == nil {
		http.Error(w, "connection ownership unavailable", http.StatusServiceUnavailable)
		return
	}
	s.mu.Lock()
	if s.active >= maxSessions || s.activeByIdentity[fingerprint] >= masqueMaxPerIdentity {
		s.mu.Unlock()
		http.Error(w, "capacity exceeded", http.StatusServiceUnavailable)
		return
	}
	s.active++
	s.activeByIdentity[fingerprint]++
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.active--; s.activeByIdentity[fingerprint]--; s.mu.Unlock() }()
	u, err := net.DialUDP("udp", nil, s.target)
	if err != nil {
		http.Error(w, "local endpoint unavailable", http.StatusBadGateway)
		return
	}
	defer u.Close()
	w.Header().Set("Capsule-Protocol", "?1")
	if s.largePackets {
		w.Header().Set(masqueLargeHeader, masqueCapabilityValue(s.adaptivePackets))
	}
	w.WriteHeader(http.StatusOK)
	stream := streamer.HTTPStream()
	// A hijacked HTTP/3 stream is caller-owned, including on session errors.
	defer func() {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		_ = stream.Close()
		_ = r.Body.Close()
	}()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	sender, stopSender := newMasqueSessionSender(ctx, stream, &s.txStats, func() {
		_ = conn.CloseWithError(2, "cancelled datagram send")
	})
	defer stopSender()
	// A long-lived session must not outlive the verified certificate.
	expiry := time.AfterFunc(time.Until(leaf.NotAfter), cancel)
	defer expiry.Stop()
	// Unexpected DATA/capsules are not part of this restricted tunnel.
	go func() {
		var one [1]byte
		n, _ := r.Body.Read(one[:])
		if n > 0 {
			cancel()
		}
	}()
	stopSocket := context.AfterFunc(ctx, func() { _ = u.Close() })
	defer stopSocket()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		maxLogical := MaxWirePacket
		if s.largePackets {
			maxLogical = MASQUELargePacket
		}
		buf := make([]byte, maxLogical+1)
		adaptiveBudget := MaxWirePacket + 1
		for {
			n, e := u.Read(buf)
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			if isUDPRefused(e) {
				continue
			}
			if e != nil {
				cancel()
				return
			}
			if ctx.Err() != nil {
				return
			}
			if n == 0 {
				continue
			}
			if n > maxLogical {
				s.oversizeDrops.Add(1)
				continue
			}
			if s.adaptivePackets {
				e = sendMASQUEAdaptiveBudget(sender, buf[:n], &adaptiveBudget)
			} else {
				e = sendMASQUEDataMode(sender, buf[:n], s.largePackets, s.adaptivePackets)
			}
			if e != nil {
				if isDatagramMTUDrop(e) {
					s.oversizeDrops.Add(1)
					continue
				}
				cancel()
				return
			}
		}
	}()
	q := newMasqueRXQueue(&s.rxStats)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := q.forward(ctx, s.largePackets, s.adaptivePackets, masqueUDPBatch(u)); err != nil {
			cancel()
		}
	}()
	for {
		p, e := stream.ReceiveDatagram(ctx)
		if e != nil || ctx.Err() != nil {
			break
		}
		data, ok := parseContextDatagram(p)
		if !ok {
			if len(p) > 0 && p[0] == 0 && len(p)-1 > MaxWirePacket {
				s.oversizeDrops.Add(1)
			}
			continue
		}
		if string(data) == masqueHeartbeatPing {
			if e = sender.SendDatagram(makeContextDatagram([]byte(masqueHeartbeatPong))); e != nil {
				break
			}
			continue
		}
		if string(data) == masqueHeartbeatPong {
			continue
		}
		q.offer(masqueRXPacket{data: data})
	}

	cancel()
	_ = u.Close()
	wg.Wait()
	q.discard()
}

// Only loopback local UDP senders are accepted. A new source port is permitted
// after the previous sender was idle long enough to avoid pinning forever.
func (c *MASQUEClient) acceptSenderLocked(addr *net.UDPAddr, now time.Time) bool {
	if addr == nil || !addr.IP.IsLoopback() || (c.expectedSender != nil && !sameUDPAddr(c.expectedSender, addr)) {
		return false
	}
	if c.sender != nil && (!c.sender.IP.Equal(addr.IP) || c.sender.Port != addr.Port) && now.Sub(c.lastLocalPacket) < masqueSenderIdle {
		return false
	}
	if c.sender == nil || !sameUDPAddr(c.sender, addr) {
		c.sender = &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
	}
	c.lastLocalPacket = now
	return true
}

// MASQUEClient maintains a single authenticated HTTP/3 CONNECT-UDP session
// exposing a loopback-only UDP entry point for the Chimera daemon.
type MASQUEClient struct {
	local            *net.UDPConn
	conn             *quic.Conn
	stream           *http3.RequestStream
	sessionMu        sync.RWMutex
	closed           atomic.Bool
	mu               sync.RWMutex
	sender           *net.UDPAddr
	expectedSender   *net.UDPAddr
	pinnedSender     atomic.Pointer[net.UDPAddr]
	lastHeartbeatAck atomic.Int64
	lastLocalPacket  time.Time // under mu
	largePackets     bool      // authenticated CONNECT extension, fail-closed on mismatch
	adaptivePackets  bool      // v3 adaptive mode, never mixed with v2
	oversizeDrops    atomic.Uint64
	rxStats          masqueRXCounters
	txStats          masqueTXCounters
	localRejects     atomic.Uint64
	remoteAddr       string
	targetAddr       string
	tlsConf          *tls.Config
	device           *tls.Certificate // door mode: signs the CONNECT proof
	closeOnce        sync.Once
	connected        atomic.Bool
	errorMu          sync.RWMutex
	lastError        string
}

func DialMASQUEClientMode(ctx context.Context, localAddr, remoteAddr, targetAddr string, tlsConf *tls.Config, large bool) (*MASQUEClient, error) {
	return DialMASQUEClientAdaptive(ctx, localAddr, remoteAddr, targetAddr, tlsConf, large, false)
}

// DialMASQUEClientAdaptive negotiates a mutually authenticated v3 packet format.
func DialMASQUEClientAdaptive(ctx context.Context, localAddr, remoteAddr, targetAddr string, tlsConf *tls.Config, large, adaptive bool) (*MASQUEClient, error) {
	if adaptive && large {
		return nil, errors.New("v2 and v3 HTTP/3 packet modes cannot both be enabled")
	}
	if err := checkMASQUETLS(tlsConf, false); err != nil {
		return nil, err
	}
	localAddrResolved, err := loopbackAddress(localAddr)
	if err != nil {
		return nil, err
	}
	target, err := loopbackAddress(targetAddr)
	if err != nil {
		return nil, err
	}
	socket, err := net.ListenUDP("udp", localAddrResolved)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*MASQUEClient, error) { _ = socket.Close(); return nil, e }
	qconn, str, err := masqueConnectMode(ctx, remoteAddr, target, tlsConf, nil, large || adaptive, adaptive)
	if err != nil {
		return fail(err)
	}
	return &MASQUEClient{local: socket, conn: qconn, stream: str, remoteAddr: remoteAddr, targetAddr: targetAddr, tlsConf: tlsConf.Clone(), largePackets: large || adaptive, adaptivePackets: adaptive}, nil
}

func masqueConnectMode(ctx context.Context, remoteAddr string, target *net.UDPAddr, tlsConf *tls.Config, device *tls.Certificate, large, adaptive bool) (*quic.Conn, *http3.RequestStream, error) {
	deadlineCtx, stop := context.WithTimeout(ctx, masqueConnectTimeout)
	defer stop()
	qcfg := &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 2 * time.Second, MaxIdleTimeout: 9 * time.Second, HandshakeIdleTimeout: 8 * time.Second}
	dial := quic.DialAddr
	if device != nil {
		dial = dialBrowser // door mode: Chrome's handshake (browser_hello.go)
	}
	qconn, err := dial(deadlineCtx, remoteAddr, tlsConf, qcfg)
	if err != nil {
		return nil, nil, err
	}
	closeConn := func(e error) (*quic.Conn, *http3.RequestStream, error) {
		_ = qconn.CloseWithError(1, "CONNECT failed")
		return nil, nil, e
	}
	htr := &http3.Transport{EnableDatagrams: true}
	hconn := htr.NewClientConn(qconn)
	select {
	case <-hconn.ReceivedSettings():
	case <-deadlineCtx.Done():
		return closeConn(fmt.Errorf("CONNECT SETTINGS timeout: %w", deadlineCtx.Err()))
	}
	settings := hconn.Settings()
	if settings == nil || !settings.EnableExtendedConnect || !settings.EnableDatagrams {
		return closeConn(errors.New("HTTP/3 peer did not enable extended CONNECT and datagrams"))
	}
	str, err := hconn.OpenRequestStream(deadlineCtx)
	if err != nil {
		return closeConn(err)
	}
	targetHost := tlsConf.ServerName
	// For IPv6 the Path is decoded and RawPath carries RFC9298 escaping.
	reqURL := &url.URL{Scheme: "https", Host: net.JoinHostPort(targetHost, "443"), Path: masquePrefix + target.IP.String() + "/" + strconv.Itoa(target.Port) + "/", RawPath: targetPath(target)}
	// Use the actual authority port so URLs remain meaningful in logs.
	_, port, e := net.SplitHostPort(remoteAddr)
	if e == nil {
		reqURL.Host = net.JoinHostPort(targetHost, port)
	}
	req := &http.Request{Method: http.MethodConnect, URL: reqURL, Host: reqURL.Host, Proto: "connect-udp", Header: http.Header{"Capsule-Protocol": []string{"?1"}}}
	if large {
		req.Header.Set(masqueLargeHeader, masqueCapabilityValue(adaptive))
	}
	if device != nil {
		auth, err := doorAuthorization(qconn, *device)
		if err != nil {
			return closeConn(err)
		}
		req.Header.Set("Authorization", auth)
	}
	if err = str.SendRequestHeader(req); err != nil {
		return closeConn(err)
	}
	type reply struct {
		resp *http.Response
		err  error
	}
	result := make(chan reply, 1)
	go func() { resp, err := str.ReadResponse(); result <- reply{resp, err} }()
	var resp *http.Response
	select {
	case got := <-result:
		resp, err = got.resp, got.err
	case <-deadlineCtx.Done():
		return closeConn(fmt.Errorf("CONNECT response timeout: %w", deadlineCtx.Err()))
	}
	if err != nil {
		return closeConn(err)
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return closeConn(fmt.Errorf("%w: %s", ErrMASQUEUnauthorized, resp.Status))
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Capsule-Protocol") != "?1" || !masqueCapabilityMatchesMode(resp.Header, large, adaptive) {
		return closeConn(fmt.Errorf("CONNECT-UDP failed: %s", resp.Status))
	}
	// No capsules are negotiated. Treat unexpected DATA as a protocol failure.
	go func() {
		var one [1]byte
		n, _ := resp.Body.Read(one[:])
		if n > 0 {
			_ = qconn.CloseWithError(3, "unexpected capsule DATA")
		}
	}()
	return qconn, str, nil
}

func (c *MASQUEClient) OversizeDrops() uint64 { return c.oversizeDrops.Load() }

// PinLocalSender binds local replies to the configured WireGuard UDP source.
// This avoids the default idle re-pin trust gap on a shared loopback host.
// Call before Serve; explicit sender config is recommended for production.
func (c *MASQUEClient) PinLocalSender(raw string) error {
	addr, err := loopbackAddress(raw)
	if err != nil {
		return err
	}
	if addr.Port == 0 {
		return errors.New("expected local sender must use a fixed nonzero UDP port")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expectedSender = addr
	c.sender = addr
	c.pinnedSender.Store(addr)
	return nil
}
func (c *MASQUEClient) currentSender() *net.UDPAddr {
	if p := c.pinnedSender.Load(); p != nil {
		return p
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sender
}
func (c *MASQUEClient) acceptLocalAddrPort(addr netip.AddrPort) bool {
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	if !addr.Addr().IsLoopback() {
		return false
	}
	if p := c.pinnedSender.Load(); p != nil {
		want := p.AddrPort()
		return addr == netip.AddrPortFrom(want.Addr().Unmap(), want.Port())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sender != nil {
		want := c.sender.AddrPort()
		if addr == netip.AddrPortFrom(want.Addr().Unmap(), want.Port()) {
			c.lastLocalPacket = time.Now()
			return true
		}
	}
	return c.acceptSenderLocked(net.UDPAddrFromAddrPort(addr), time.Now())
}
func (c *MASQUEClient) Connected() bool { return c.connected.Load() }
func (c *MASQUEClient) LastError() string {
	c.errorMu.RLock()
	defer c.errorMu.RUnlock()
	return c.lastError
}
func (c *MASQUEClient) setError(err error) {
	c.errorMu.Lock()
	if err == nil {
		c.lastError = ""
	} else {
		c.lastError = err.Error()
	}
	c.errorMu.Unlock()
}

// Retry delay adds small cryptographic jitter to avoid synchronized reconnects.
func masqueRetryDelay(base time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(base/5)+1))
	if err != nil {
		return base
	}
	return base + time.Duration(n.Int64())
}
func masqueNextBackoff(backoff time.Duration) time.Duration {
	if backoff >= masqueMaxBackoff/2 {
		return masqueMaxBackoff
	}
	return backoff * 2
}
func masquePermanentError(err error) bool {
	if errors.Is(err, ErrMASQUEUnauthorized) {
		return true
	}
	// TLS alerts received from the *remote* peer have no wrapped x509 error.
	// Only known certificate/authorization alerts are permanent, not generic
	// QUIC transport failures or timeouts.
	var te *quic.TransportError
	if errors.As(err, &te) {
		switch uint64(te.ErrorCode) {
		case 0x100 + 42, 0x100 + 43, 0x100 + 44, 0x100 + 45, 0x100 + 46, 0x100 + 48, 0x100 + 49:
			return true
		}
	}
	var certInvalid x509.CertificateInvalidError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	return errors.As(err, &certInvalid) || errors.As(err, &unknownAuthority) || errors.As(err, &hostname)
}
func (c *MASQUEClient) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.connected.Store(false)
		c.sessionMu.RLock()
		conn := c.conn
		c.sessionMu.RUnlock()
		if conn != nil {
			_ = conn.CloseWithError(0, "closed")
		}
		err = c.local.Close()
	})
	return err
}

// Serve reconnects the authenticated HTTP/3 session without rebinding the
// daemon-facing local socket. The tunnel stays fail-closed while disconnected.
func (c *MASQUEClient) Serve(ctx context.Context) error {
	defer c.Close()
	backoff := masqueMinBackoff
	for {
		if ctx.Err() != nil || c.closed.Load() {
			return nil
		}
		started := time.Now()
		err := c.serveOnce(ctx)
		c.connected.Store(false)
		c.setError(err)
		if time.Since(started) >= 15*time.Second {
			backoff = masqueMinBackoff
		} else {
			backoff = masqueNextBackoff(backoff)
		}
		if ctx.Err() != nil || c.closed.Load() {
			return nil
		}
		c.sessionMu.RLock()
		oldConn := c.conn
		c.sessionMu.RUnlock()
		_ = oldConn.CloseWithError(1, "reconnecting")
		// A separate reader discards packets while disconnected so that stale
		// WireGuard handshakes are not replayed in a burst after reconnection.
		drainCtx, stopDrain := context.WithCancel(ctx)
		var drainWG sync.WaitGroup
		drainWG.Add(1)
		drainErrors := make(chan error, 1)
		go func() {
			defer drainWG.Done()
			if e := c.drainDisconnected(drainCtx); e != nil {
				select {
				case drainErrors <- e:
				default:
				}
			}
		}()
		attempts := 0
		outageStart := time.Now()
		for {
			if c.closed.Load() || ctx.Err() != nil {
				stopDrain()
				drainWG.Wait()
				return nil
			}
			if attempts >= masqueMaxReconnectAttempts || time.Since(outageStart) > 90*time.Second {
				stopDrain()
				drainWG.Wait()
				return fmt.Errorf("HTTP/3 connection unavailable after %d reconnect attempts: %s", attempts, c.LastError())
			}
			timer := time.NewTimer(masqueRetryDelay(backoff))
			select {
			case <-ctx.Done():
				timer.Stop()
				stopDrain()
				drainWG.Wait()
				return nil
			case e := <-drainErrors:
				timer.Stop()
				stopDrain()
				drainWG.Wait()
				return fmt.Errorf("local UDP receiver failed while disconnected: %w", e)
			case <-timer.C:
			}
			attempts++
			target, parseErr := loopbackAddress(c.targetAddr)
			if parseErr != nil {
				stopDrain()
				drainWG.Wait()
				return parseErr
			}
			attemptCtx, attemptCancel := context.WithDeadline(ctx, outageStart.Add(90*time.Second))
			conn, str, e := masqueConnectMode(attemptCtx, c.remoteAddr, target, c.tlsConf, c.device, c.largePackets, c.adaptivePackets)
			attemptCancel()
			if e == nil {
				c.sessionMu.Lock()
				if c.closed.Load() {
					c.sessionMu.Unlock()
					_ = conn.CloseWithError(0, "closed")
					stopDrain()
					drainWG.Wait()
					return nil
				}
				c.conn, c.stream = conn, str
				c.sessionMu.Unlock()
				// A previous outage is no longer current once CONNECT succeeds.
				// Keep connection-health independent of packet-hot-path locking.
				c.setError(nil)
				stopDrain()
				drainWG.Wait()
				select {
				case e := <-drainErrors:
					return fmt.Errorf("local UDP receiver failed during reconnect: %w", e)
				default:
				}
				break
			}
			c.setError(e)
			if masquePermanentError(e) {
				stopDrain()
				drainWG.Wait()
				return fmt.Errorf("HTTP/3 permanent reconnect failure: %w", e)
			}
			backoff = masqueNextBackoff(backoff)
		}
	}
}
func (c *MASQUEClient) serveOnce(parent context.Context) error {
	c.sessionMu.RLock()
	qconn, stream := c.conn, c.stream
	c.sessionMu.RUnlock()
	ctx, cancel := context.WithCancel(parent)
	c.lastHeartbeatAck.Store(time.Now().UnixNano())
	defer cancel()
	errCh := make(chan error, 4)
	// Only this session owns the socket reader/writer until all workers exit.
	_ = c.local.SetDeadline(time.Time{})
	interrupted := make(chan struct{})
	stopIO := context.AfterFunc(ctx, func() { _ = c.local.SetDeadline(time.Now()); close(interrupted) })
	q := newMasqueRXQueue(&c.rxStats)
	sender, stopSender := newMasqueSessionSender(ctx, stream, &c.txStats, func() {
		_ = qconn.CloseWithError(2, "cancelled datagram send")
	})
	defer stopSender()
	var wg sync.WaitGroup
	wg.Add(5)
	defer func() {
		cancel()
		_ = qconn.CloseWithError(0, "session ended")
		if !stopIO() {
			<-interrupted
		} else {
			_ = c.local.SetDeadline(time.Now())
		}
		wg.Wait()
		q.discard()
		_ = c.local.SetDeadline(time.Time{})
	}()
	// The watchdog is independent of the potentially blocked heartbeat sender.
	go func() {
		defer wg.Done()
		watchMasqueHeartbeat(ctx, masqueHeartbeatEvery, masqueHeartbeatDeadline, func() time.Time {
			return time.Unix(0, c.lastHeartbeatAck.Load())
		}, func() {
			select {
			case errCh <- errors.New("HTTP/3 peer heartbeat expired"):
			default:
			}
			_ = qconn.CloseWithError(2, "peer heartbeat deadline")
		})
	}()
	// A healthy UDP socket alone does not imply the remote HTTP/3 process is
	// alive. Require a reply from the authenticated HTTP/3 peer. No fallback.
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(masqueHeartbeatEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if e := sender.SendDatagram(makeContextDatagram([]byte(masqueHeartbeatPing))); e != nil {
				select {
				case errCh <- e:
				default:
				}
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		maxLogical := MaxWirePacket
		if c.largePackets {
			maxLogical = MASQUELargePacket
		}
		buf := make([]byte, maxLogical+1)
		adaptiveBudget := MaxWirePacket + 1
		for {
			n, addr, e := c.local.ReadFromUDPAddrPort(buf)
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			if e != nil {
				select {
				case errCh <- e:
				default:
				}
				return
			}
			if ctx.Err() != nil {
				return
			}
			if n > maxLogical {
				c.oversizeDrops.Add(1)
				continue
			}
			if n == 0 || !addr.Addr().Unmap().IsLoopback() {
				continue
			}
			accepted := c.acceptLocalAddrPort(addr)
			if !accepted {
				c.localRejects.Add(1)
				continue
			}
			if c.adaptivePackets {
				e = sendMASQUEAdaptiveBudget(sender, buf[:n], &adaptiveBudget)
			} else {
				e = sendMASQUEDataMode(sender, buf[:n], c.largePackets, c.adaptivePackets)
			}
			if e != nil {
				if isDatagramMTUDrop(e) {
					c.oversizeDrops.Add(1)
					continue
				}
				select {
				case errCh <- e:
				default:
				}
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		batchWrite := masqueUDPBatch(c.local)
		write := func(p []masqueRXPacket) (int, error) {
			// Explicit pins are immutable during Serve (as documented).
			if pinned := c.pinnedSender.Load(); pinned != nil {
				for i, v := range p {
					if v.dest != pinned {
						if i == 0 {
							return 0, errMasqueRXStale
						}
						return batchWrite(p[:i])
					}
				}
				return batchWrite(p)
			}
			for i, v := range p {
				if c.currentSender() != v.dest {
					return i, errMasqueRXStale
				}
				if _, err := c.local.WriteToUDP(v.data, v.dest); err != nil {
					return i, err
				}
			}
			return len(p), nil
		}
		if err := q.forward(ctx, c.largePackets, c.adaptivePackets, write); err != nil {
			select {
			case errCh <- err:
			default:
			}
		}

	}()
	go func() {
		defer wg.Done()
		for {
			p, e := stream.ReceiveDatagram(ctx)
			if e != nil {
				select {
				case errCh <- e:
				default:
				}
				return
			}
			if ctx.Err() != nil {
				return
			}
			data, ok := parseContextDatagram(p)
			if !ok {
				if len(p) > 0 && p[0] == 0 && len(p)-1 > MaxWirePacket {
					c.oversizeDrops.Add(1)
				}
				continue
			}
			if string(data) == masqueHeartbeatPong {
				c.connected.Store(true)
				c.lastHeartbeatAck.Store(time.Now().UnixNano())
				continue
			}
			if string(data) == masqueHeartbeatPing {
				continue
			}
			c.connected.Store(true)
			if dest := c.currentSender(); dest != nil {
				q.offer(masqueRXPacket{data: data, dest: dest})
			}
		}
	}()

	select {
	case <-ctx.Done():
		return nil
	case e := <-errCh:
		if ctx.Err() != nil {
			return nil
		}
		return e
	}
}

// drainDisconnected actively discards local packets while no remote session is
// usable. The UDP listener remains bound, preserving the daemon configuration.
func (c *MASQUEClient) drainDisconnected(ctx context.Context) error {
	buf := make([]byte, MaxWirePacket+1)
	for ctx.Err() == nil {
		_ = c.local.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, _, err := c.local.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil || c.closed.Load() {
				return nil
			}
			c.setError(fmt.Errorf("local UDP drain stopped: %w", err))
			return err
		}
		if n > MaxWirePacket {
			c.oversizeDrops.Add(1)
		}
	}
	return nil
}
