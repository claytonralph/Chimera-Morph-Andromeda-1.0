// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
// Package quicbridge is an opt-in RFC 9221 QUIC DATAGRAM carrier for already
// encrypted WireGuard packets. This is NOT HTTP/3, CONNECT-UDP, or MASQUE.
package quicbridge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
)

const (
	ALPN = "chimera-wg-quic-datagram-v1"
	// ALPNLarge is an explicitly opt-in and mutually incompatible carrier.
	// Small packets remain QUIC DATAGRAMs. Large packets use bounded unidirectional
	// QUIC streams so IP fragmentation is never assumed.
	ALPNLarge       = "chimera-wg-quic-hybrid-v2"
	MaxStreamPacket = 4096
	// Conservative packet ceiling until a negotiated path-MTU mechanism exists.
	MaxWirePacket = 1100
	maxSessions   = 32
)

func quicOptionsFor(large bool) *quic.Config {
	c := &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 2 * time.Second, MaxIdleTimeout: 9 * time.Second, HandshakeIdleTimeout: 8 * time.Second, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1}
	if large {
		c.MaxIncomingUniStreams = 8
	}
	return c
}

// Door mode (door.go) carries the hybrid format under the website's h3 ALPN.
func largeMode(c *tls.Config) bool {
	return c != nil && len(c.NextProtos) == 1 && (c.NextProtos[0] == ALPNLarge || c.NextProtos[0] == doorALPN)
}
func largeConnection(c *quic.Conn) bool {
	p := c.ConnectionState().TLS.NegotiatedProtocol
	return p == ALPNLarge || p == doorALPN
}

// Each stream carries exactly one whole packet; its FIN is the boundary.
// Use a short deadline to prevent a peer from monopolizing a receiver slot.
func sendLargePacket(c *quic.Conn, p []byte) error {
	if !largeConnection(c) || len(p) == 0 || len(p) > MaxStreamPacket {
		return errors.New("invalid hybrid stream packet")
	}
	ctx, cancel := context.WithTimeout(c.Context(), 3*time.Second)
	defer cancel()
	stream, err := c.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	_ = stream.SetWriteDeadline(time.Now().Add(3 * time.Second))
	n, err := stream.Write(p)
	if err != nil || n != len(p) {
		stream.CancelWrite(0)
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	return stream.Close()
}
func sendPacket(c *quic.Conn, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if len(p) > MaxWirePacket {
		return sendLargePacket(c, p)
	}
	// Pinned quic-go v0.59.1 copies p into its owned DatagramFrame
	// before queueing; a second copy here is redundant.
	err := c.SendDatagram(p)
	if largeConnection(c) && isDatagramMTUDrop(err) {
		return sendLargePacket(c, p)
	}
	return err
}

// A single bounded receive worker avoids one goroutine per remotely opened stream.
// Any malformed or stalled stream is discarded, never delivered to the UDP endpoint.
// The delivery callback must consume the borrowed packet synchronously. Both
// callers write to UDP before returning. Reuse one bounded scratch buffer per
// session, not one allocation per packet; retain the serial receive order.
func receiveLargePackets(ctx context.Context, c *quic.Conn, deliver func([]byte) error) error {
	buf := make([]byte, MaxStreamPacket+1)
	for ctx.Err() == nil {
		stream, err := c.AcceptUniStream(ctx)
		if err != nil {
			return err
		}
		if doorControlStream(c, stream.StreamID()) {
			continue // the website's HTTP/3 control stream, not a packet
		}
		_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := readBoundedPacket(stream, buf)
		if err != nil || n == 0 || n > MaxStreamPacket {
			stream.CancelRead(0)
			continue
		}
		if err := deliver(buf[:n:n]); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// readBoundedPacket requires an actual EOF (QUIC FIN), not merely a full
// read. A full MaxStreamPacket+1 buffer is oversized and must be rejected.
func readBoundedPacket(r io.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		k, err := r.Read(buf[n:])
		n += k
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if k == 0 {
			return n, io.ErrNoProgress
		}
	}
	return n, nil
}

func loopbackAddress(addr string) (*net.UDPAddr, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	if a.IP == nil || !a.IP.IsLoopback() {
		return nil, fmt.Errorf("local packet endpoint %q must resolve to a loopback IP", addr)
	}
	return a, nil
}

func checkTLS(c *tls.Config, server bool) error {
	if c == nil {
		return errors.New("TLS configuration required")
	}
	if c.MinVersion < tls.VersionTLS13 {
		return errors.New("TLS 1.3 minimum required")
	}
	if len(c.NextProtos) != 1 || (c.NextProtos[0] != ALPN && c.NextProtos[0] != ALPNLarge) {
		return fmt.Errorf("ALPN must be %q", ALPN)
	}
	if !server && (c.InsecureSkipVerify || c.ServerName == "" || c.RootCAs == nil || len(c.Certificates) == 0) {
		return errors.New("client TLS requires CA validation, server name and mutual certificate")
	}
	if server && (len(c.Certificates) == 0 || c.ClientAuth != tls.RequireAndVerifyClientCert || c.ClientCAs == nil) {
		return errors.New("server TLS requires certificate and verified client certificates")
	}
	return nil
}

// Server accepts mutually authenticated QUIC sessions and forwards individual
// datagrams to the loopback endpoint of the native Chimera WireGuard daemon.
// Each QUIC connection gets its own UDP socket, preserving WireGuard peer roaming.
type Server struct {
	listener         *quic.Listener
	upstream         *net.UDPAddr
	mu               sync.Mutex
	active           int
	activeByIdentity map[[32]byte]int
	oversizeDrops    atomic.Uint64
	door             *doorRaw // door mode (door.go); nil for client certificates
}

// ListenServerPinned supports up to MaxClientPins explicit client certificate pins (one per device) for
// controlled leaf-certificate rotation. The CA is still independently verified.
func ListenServerPinned(listenAddr, upstreamAddr string, tlsConf *tls.Config, clientPins string) (*Server, error) {
	pins, err := parsePins(clientPins)
	if err != nil {
		return nil, err
	}

	if err := checkTLS(tlsConf, true); err != nil {
		return nil, err
	}
	upstream, err := loopbackAddress(upstreamAddr)
	if err != nil {
		return nil, err
	}
	secured := tlsConf.Clone()
	previousVerify := secured.VerifyConnection
	secured.VerifyConnection = func(cs tls.ConnectionState) error {
		if previousVerify != nil {
			if err := previousVerify(cs); err != nil {
				return err
			}
		}
		if !permittedCertificate(cs.PeerCertificates, pins) {
			return errors.New("QUIC client certificate not authorized")
		}
		return nil
	}
	listener, err := quic.ListenAddr(listenAddr, secured, quicOptionsFor(largeMode(secured)))
	if err != nil {
		return nil, err
	}
	return &Server{listener: listener, upstream: upstream, activeByIdentity: make(map[[32]byte]int)}, nil
}

func (s *Server) Close() error          { return s.listener.Close() }
func (s *Server) OversizeDrops() uint64 { return s.oversizeDrops.Load() }

func (s *Server) Serve(ctx context.Context) error {
	defer s.Close()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-done:
		}
	}()
	defer close(done)
	for {
		c, err := s.listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if s.door != nil {
			go s.serveDoor(ctx, c)
			continue
		}
		certs := c.ConnectionState().TLS.PeerCertificates
		if len(certs) == 0 {
			_ = c.CloseWithError(1, "client certificate required")
			continue
		}
		identity := sha256.Sum256(certs[0].Raw)
		if !s.claim(identity) {
			_ = c.CloseWithError(1, "client session limit")
			continue
		}
		go func() {
			defer s.release(identity)
			s.serveSession(ctx, c, certs[0], nil)
		}()
	}
}

// claim reserves a session slot for one device identity.
func (s *Server) claim(identity [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= maxSessions || s.activeByIdentity[identity] >= 4 {
		return false
	}
	s.active++
	s.activeByIdentity[identity]++
	return true
}

func (s *Server) release(identity [32]byte) {
	s.mu.Lock()
	s.active--
	s.activeByIdentity[identity]--
	s.mu.Unlock()
}

// serveSession relays one admitted connection. leaf is the device
// certificate; the session ends when it expires. knock, in door mode, holds
// the device's proof datagram and the acknowledgement to repeat if the
// device sends it again (its first acknowledgement may have been lost).
func (s *Server) serveSession(ctx context.Context, c *quic.Conn, leaf *x509.Certificate, knock *doorKnock) {
	defer c.CloseWithError(0, "session closed")
	u, err := net.DialUDP("udp", nil, s.upstream)
	if err != nil {
		return
	}
	defer u.Close()
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Expired client identity must not continue authorizing a long session.
	if leaf == nil {
		return
	}
	expiry := time.AfterFunc(time.Until(leaf.NotAfter), func() { cancel(); _ = c.CloseWithError(3, "client certificate expired") })
	defer expiry.Stop()
	var wg sync.WaitGroup
	wg.Add(1)
	if largeConnection(c) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = receiveLargePackets(sessionCtx, c, func(p []byte) error { _, err := u.Write(p); return err })
			cancel()
		}()
	}
	go func() {
		defer wg.Done()
		buf := make([]byte, maxPacketForConnection(c)+1)
		defer cancel() // failure on return path must stop client-to-server forwarding
		for {
			_ = u.SetReadDeadline(time.Now().Add(time.Second))
			n, err := u.Read(buf)
			if err != nil {
				if isUDPRefused(err) {
					continue
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					select {
					case <-sessionCtx.Done():
						return
					default:
						continue
					}
				}
				return
			}
			if n == 0 {
				continue
			}
			if n > maxPacketForConnection(c) {
				s.oversizeDrops.Add(1)
				continue
			}
			if err = sendPacket(c, buf[:n]); err != nil {
				if isDatagramMTUDrop(err) {
					s.oversizeDrops.Add(1)
					continue
				}
				return
			}
		}
	}()
	for {
		p, err := c.ReceiveDatagram(sessionCtx)
		if err != nil {
			break
		}
		if len(p) == 0 {
			continue
		}
		if knock.repeated(p) {
			_ = c.SendDatagram(knock.ack)
			continue
		}
		if len(p) > MaxWirePacket {
			s.oversizeDrops.Add(1)
			continue
		}
		if _, err = u.Write(p); err != nil {
			break
		}
	}
	cancel()
	_ = u.Close()
	wg.Wait()
}

// Client preserves its loopback listener across authenticated QUIC reconnects.
// It does not change the WireGuard daemon's endpoint or cryptographic keys.
type Client struct {
	local           *net.UDPConn
	conn            *quic.Conn
	connMu          sync.RWMutex
	remoteAddr      string
	tlsConf         *tls.Config
	device          *tls.Certificate // door mode: signs the knock
	mu              sync.RWMutex
	lastLocal       *net.UDPAddr
	expectedSender  *net.UDPAddr
	lastLocalPacket time.Time
	oversizeDrops   atomic.Uint64
	connected       atomic.Bool
	errorMu         sync.RWMutex
	lastError       string
	closed          atomic.Bool
	closeOnce       sync.Once
}

func DialClient(ctx context.Context, localAddr, remoteAddr string, tlsConf *tls.Config) (*Client, error) {
	if err := checkTLS(tlsConf, false); err != nil {
		return nil, err
	}
	listen, err := loopbackAddress(localAddr)
	if err != nil {
		return nil, err
	}
	local, err := net.ListenUDP("udp", listen)
	if err != nil {
		return nil, err
	}
	conn, err := quic.DialAddr(ctx, remoteAddr, tlsConf, quicOptionsFor(largeMode(tlsConf)))
	if err != nil {
		_ = local.Close()
		return nil, err
	}
	return &Client{local: local, conn: conn, remoteAddr: remoteAddr, tlsConf: tlsConf.Clone()}, nil
}

func (c *Client) OversizeDrops() uint64 { return c.oversizeDrops.Load() }
func (c *Client) Connected() bool       { return c.connected.Load() }
func (c *Client) LastError() string     { c.errorMu.RLock(); defer c.errorMu.RUnlock(); return c.lastError }
func (c *Client) setError(err error) {
	c.errorMu.Lock()
	if err == nil {
		c.lastError = ""
	} else {
		c.lastError = err.Error()
	}
	c.errorMu.Unlock()
}
func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.connected.Store(false)
		c.connMu.RLock()
		conn := c.conn
		c.connMu.RUnlock()
		if conn != nil {
			_ = conn.CloseWithError(0, "closed")
		}
		err = c.local.Close()
	})
	return err
}

// PinLocalSender restricts the loopback sender to a known WireGuard socket.
// Call before Serve. This is endpoint pinning, not OS-process authentication.
func (c *Client) PinLocalSender(raw string) error {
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
	c.lastLocal = nil
	return nil
}
func (c *Client) acceptSenderLocked(addr *net.UDPAddr, now time.Time) bool {
	if addr == nil || !addr.IP.IsLoopback() || (c.expectedSender != nil && !sameUDPAddr(c.expectedSender, addr)) {
		return false
	}
	if c.lastLocal != nil && !sameUDPAddr(c.lastLocal, addr) && now.Sub(c.lastLocalPacket) < 2*time.Second {
		return false
	}
	c.lastLocal = &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
	c.lastLocalPacket = now
	return true
}
func (c *Client) drainDisconnected(ctx context.Context) {
	buf := make([]byte, maxPacketForMode(largeMode(c.tlsConf))+1)
	for ctx.Err() == nil {
		_ = c.local.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, _, err := c.local.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if n > maxPacketForMode(largeMode(c.tlsConf)) {
			c.oversizeDrops.Add(1)
		}
	}
}
func (c *Client) Serve(ctx context.Context) error {
	defer c.Close()
	backoff := masqueMinBackoff
	for ctx.Err() == nil && !c.closed.Load() {
		started := time.Now()
		c.connMu.RLock()
		conn := c.conn
		c.connMu.RUnlock()
		err := c.serveOnce(ctx, conn)
		c.connected.Store(false)
		c.setError(err)
		if ctx.Err() != nil || c.closed.Load() {
			return nil
		}
		_ = conn.CloseWithError(0, "reconnecting")
		if time.Since(started) >= 15*time.Second {
			backoff = masqueMinBackoff
		} else {
			backoff = masqueNextBackoff(backoff)
		}
		drainCtx, stopDrain := context.WithCancel(ctx)
		var drainWG sync.WaitGroup
		drainWG.Add(1)
		go func() { defer drainWG.Done(); c.drainDisconnected(drainCtx) }()
		var connNew *quic.Conn
		attempts := 0
		for {
			if ctx.Err() != nil || c.closed.Load() {
				stopDrain()
				drainWG.Wait()
				return nil
			}
			if attempts >= masqueMaxReconnectAttempts {
				stopDrain()
				drainWG.Wait()
				return fmt.Errorf("QUIC connection unavailable after %d reconnect attempts: %s", attempts, c.LastError())
			}
			timer := time.NewTimer(masqueRetryDelay(backoff))
			select {
			case <-ctx.Done():
				timer.Stop()
				stopDrain()
				drainWG.Wait()
				return nil
			case <-timer.C:
			}
			attempts++
			attemptCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
			connNew, err = c.dial(attemptCtx)
			cancel()
			if err == nil {
				break
			}
			c.setError(err)
			if masquePermanentError(err) {
				stopDrain()
				drainWG.Wait()
				return fmt.Errorf("QUIC permanent reconnect failure: %w", err)
			}
			backoff = masqueNextBackoff(backoff)
		}
		stopDrain()
		drainWG.Wait()
		c.connMu.Lock()
		if c.closed.Load() {
			c.connMu.Unlock()
			_ = connNew.CloseWithError(0, "closed")
			return nil
		}
		c.conn = connNew
		c.connMu.Unlock()
	}
	return nil
}
func (c *Client) serveOnce(parent context.Context, conn *quic.Conn) error {
	ctx, cancel := context.WithCancel(parent)
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	if largeConnection(conn) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := receiveLargePackets(ctx, conn, func(p []byte) error {
				c.mu.RLock()
				dst := c.lastLocal
				c.mu.RUnlock()
				if dst == nil {
					return nil
				}
				_, err := c.local.WriteToUDP(p, dst)
				if err == nil {
					c.connected.Store(true)
					c.setError(nil)
				}
				return err
			})
			select {
			case errCh <- err:
			default:
			}
		}()
	}
	defer func() { cancel(); _ = conn.CloseWithError(0, "transport ended"); wg.Wait() }()
	go func() {
		defer wg.Done()
		buf := make([]byte, maxPacketForConnection(conn)+1)
		for {
			_ = c.local.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			n, addr, err := c.local.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					if ctx.Err() == nil {
						continue
					}
					return
				}
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if !addr.IP.IsLoopback() || n == 0 {
				continue
			}
			if n > maxPacketForConnection(conn) {
				c.oversizeDrops.Add(1)
				continue
			}
			c.mu.Lock()
			accepted := c.acceptSenderLocked(addr, time.Now())
			c.mu.Unlock()
			if !accepted {
				continue
			}
			if err = sendPacket(conn, buf[:n]); err != nil {
				if isDatagramMTUDrop(err) {
					c.oversizeDrops.Add(1)
					continue
				}
				select {
				case errCh <- err:
				default:
				}
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			p, err := conn.ReceiveDatagram(ctx)
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if len(p) == 0 || repeatedAck(conn, p) {
				continue
			}
			if len(p) > MaxWirePacket {
				c.oversizeDrops.Add(1)
				continue
			}
			c.mu.RLock()
			dst := c.lastLocal
			c.mu.RUnlock()
			if dst == nil {
				continue
			}
			if _, err := c.local.WriteToUDP(p, dst); err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			c.connected.Store(true)
			c.setError(nil)
		}
	}()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

// A path-MTU contraction can make a previously valid QUIC DATAGRAM too large.
// Dropping this one packet must not tear down the authenticated QUIC session.
// Genuine connection errors still trigger the existing reconnect behavior.
func isDatagramMTUDrop(err error) bool {
	var tooLarge *quic.DatagramTooLargeError
	return errors.As(err, &tooLarge)
}

func maxPacketForMode(large bool) int {
	if large {
		return MaxStreamPacket
	}
	return MaxWirePacket
}
func maxPacketForConnection(c *quic.Conn) int { return maxPacketForMode(largeConnection(c)) }
