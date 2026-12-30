// SPDX-License-Identifier: Apache-2.0

// Package tlsbridge implements an experimental, mutually authenticated TCP/TLS
// packet session. It is not registered with the Chimera production controller.
package tlsbridge

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/door"
)

const (
	// Outside door mode the carrier deliberately advertises no ALPN protocol.
	// Its application framing is a private packet stream, not HTTP/2 or
	// HTTP/1.1, and the server rejects ClientHellos that offer ALPN. Door mode
	// (door.go) is the website disguise: it offers the website's ALPN and
	// serves the website to anyone who is not a device.
	MaxPacket = 4096
	// maxBatchBytes bounds one coalesced write to a single maximum-size TLS
	// record (16 KiB of plaintext).
	maxBatchBytes    = 16 * 1024
	handshakeTimeout = 8 * time.Second
	frameTimeout     = 5 * time.Second
	// The authenticated server writes this only after its client pin check.
	readyByte = 0x01
)

var ErrPacketSize = errors.New("tlsbridge: invalid packet size")
var ErrSessionIdle = errors.New("tlsbridge: managed session idle timeout")

// Session owns a single authenticated connection. One reader and one writer
// may operate concurrently. Calls in the same direction are serialized.
// A wire or I/O error closes the session; reconnect requires fresh authentication.
type Session struct {
	raw             net.Conn
	conn            net.Conn // the TLS connection (crypto/tls, or uTLS for a door device)
	readMu, writeMu sync.Mutex
	closed          atomic.Bool
	closeOnce       sync.Once
	closeErr        error
	readIdle        time.Duration // managed relay inactivity limit; zero disables it
	activity        chan struct{} // buffered activity notifications, configured before relay ownership
	wbuf            []byte        // write scratch, guarded by writeMu
	// padBucket > 0 selects the padded frame format negotiated at setup:
	// every packet is zero-padded up to a multiple of padBucket bytes so the
	// TLS record sizes no longer reveal exact inner packet sizes.
	padBucket int
	rbuf      []byte // padded read scratch, guarded by readMu
}

func config(cert tls.Certificate, roots *x509.CertPool) (*tls.Config, error) {
	if roots == nil {
		return nil, errors.New("tlsbridge: explicit CA and local certificate required")
	}
	owned, err := cloneTLSCertificate(cert)
	if err != nil {
		return nil, err
	}
	c := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{owned}, SessionTicketsDisabled: true}
	c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedProtos) != 0 {
			return nil, errors.New("tlsbridge: ALPN is not supported")
		}
		return nil, nil
	}
	return c, nil
}

func dialMode(ctx context.Context, address, serverName string, cert tls.Certificate, roots *x509.CertPool, padded bool) (*Session, error) {
	if ctx == nil {
		return nil, errors.New("tlsbridge: session context required")
	}
	if strings.TrimSpace(serverName) == "" {
		return nil, errors.New("tlsbridge: explicit server name required")
	}
	c, err := config(cert, roots)
	if err != nil {
		return nil, err
	}
	c.ServerName = serverName
	c.RootCAs = roots.Clone()
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	raw, err := (&net.Dialer{Control: door.OutsideControl}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, c)
	return establish(ctx, raw, tc, false, nil, 0, padded, standardPolicy(tc, false))
}

func acceptMode(ctx context.Context, raw net.Conn, cert tls.Certificate, roots *x509.CertPool, pins [][sha256.Size]byte, admit func(context.Context) error, readIdle time.Duration, padded bool) (*Session, error) {
	if raw == nil {
		return nil, errors.New("tlsbridge: connection required")
	}
	if ctx == nil {
		raw.Close()
		return nil, errors.New("tlsbridge: session context required")
	}
	c, err := config(cert, roots)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if len(pins) == 0 || len(pins) > 4 {
		raw.Close()
		return nil, errors.New("tlsbridge: one to four client pins required")
	}
	allowed := append([][sha256.Size]byte(nil), pins...)
	for i, p := range allowed {
		for _, q := range allowed[:i] {
			if p == q {
				raw.Close()
				return nil, errors.New("tlsbridge: duplicate client pin")
			}
		}
	}
	c.ClientAuth = tls.RequireAndVerifyClientCert
	c.ClientCAs = roots.Clone()
	c.VerifyConnection = func(s tls.ConnectionState) error {
		if s.NegotiatedProtocol != "" || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
			return errors.New("tlsbridge: peer authentication incomplete")
		}
		digest := sha256.Sum256(s.PeerCertificates[0].Raw)
		match := 0
		for _, p := range allowed {
			match |= subtle.ConstantTimeCompare(digest[:], p[:])
		}
		if match != 1 {
			return errors.New("tlsbridge: unauthorised client certificate")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	tc := tls.Server(raw, c)
	return establish(ctx, raw, tc, true, admit, readIdle, padded, standardPolicy(tc, false))
}

// handshaker is a TLS connection: crypto/tls's, or uTLS's for a door device.
type handshaker interface {
	net.Conn
	HandshakeContext(context.Context) error
}

// standardPolicy checks a crypto/tls session after its handshake. doorAuth
// marks a connection whose peer was authenticated by a door proof after a
// website handshake (see door.go): ALPN is then the website's and the
// server holds no verified client chain.
func standardPolicy(c *tls.Conn, doorAuth bool) func() error {
	return func() error {
		state := c.ConnectionState()
		if state.Version != tls.VersionTLS13 || (!doorAuth && (state.NegotiatedProtocol != "" || len(state.VerifiedChains) == 0)) {
			return errors.New("tlsbridge: TLS authentication or ALPN policy mismatch")
		}
		return nil
	}
}

// establish completes a session: the handshake (a no-op when already done),
// the policy check, then admission and the mode agreement.
func establish(ctx context.Context, raw net.Conn, c handshaker, server bool, admit func(context.Context) error, readIdle time.Duration, padded bool, policy func() error) (*Session, error) {
	s := &Session{raw: raw, conn: c}
	s.setReadIdle(readIdle)
	success := false
	defer func() {
		if !success {
			s.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return nil, err
	}
	// Also interrupts the post-handshake admission byte on early cancellation.
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if err := policy(); err != nil {
		return nil, err
	}
	if padded {
		// The padded handshake is a mode agreement, not an admission
		// decision: the listener's admission check still runs first.
		if server && admit != nil {
			if err := admit(ctx); err != nil {
				return nil, err
			}
		}
		if err := negotiatePadded(c, server); err != nil {
			return nil, err
		}
		s.padBucket = PaddedBucket
	} else if server {
		if admit != nil {
			if err := admit(ctx); err != nil {
				return nil, err
			}
		}
		if err := writeFull(c, []byte{readyByte}); err != nil {
			return nil, err
		}
	} else {
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return nil, err
		}
		if b[0] != readyByte {
			return nil, errors.New("tlsbridge: admission rejected")
		}
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	success = true
	return s, nil
}

// Close interrupts both directions immediately, including stalled TLS writes.
// The TCP connection is deliberately closed without waiting for close_notify.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.raw != nil {
			s.closeErr = s.raw.Close()
		}
	})
	return s.closeErr
}

// ReadPacket reads a complete packet into dst, which must have MaxPacket bytes.
// Unmanaged sessions may wait indefinitely for the first header byte. Managed
// relays enforce bidirectional inactivity; partial frames always have a fixed deadline.
func (s *Session) ReadPacket(dst []byte) (int, error) {
	if s == nil || s.conn == nil {
		return 0, net.ErrClosed
	}
	if len(dst) < MaxPacket {
		return 0, fmt.Errorf("tlsbridge: receive buffer needs %d bytes", MaxPacket)
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := s.readPacket(dst)
	if err != nil {
		s.Close()
		return 0, err
	}
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	s.markActivity()
	return n, nil
}
func (s *Session) readPacket(dst []byte) (int, error) {
	if s.padBucket > 0 {
		if cap(s.rbuf) < MaxPaddedPayload {
			s.rbuf = make([]byte, MaxPaddedPayload)
		}
		return readPaddedFrame(s, dst, s.rbuf[:MaxPaddedPayload])
	}
	var header [2]byte
	if s.readIdle > 0 {
		if err := s.conn.SetReadDeadline(time.Now().Add(s.readIdle)); err != nil {
			return 0, err
		}
	}
	if _, err := io.ReadFull(s.conn, header[:1]); err != nil {
		return 0, err
	}
	if err := s.conn.SetReadDeadline(time.Now().Add(frameTimeout)); err != nil {
		return 0, err
	}
	if _, err := io.ReadFull(s.conn, header[1:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	// A caller buffer shorter than the frame is an error, never a slice panic.
	if n == 0 || n > MaxPacket || n > len(dst) {
		return 0, ErrPacketSize
	}
	if _, err := io.ReadFull(s.conn, dst[:n]); err != nil {
		return 0, err
	}
	if err := s.conn.SetReadDeadline(time.Time{}); err != nil {
		return 0, err
	}
	return n, nil
}

// WritePackets frames several packets into one TLS write (normally one TLS
// record and one system call). The wire format is unchanged: each packet is
// still a two-byte length followed by its bytes, so the reader is unaffected.
// All packets are validated before anything is written. Total framed size
// must not exceed maxBatchBytes. A single valid packet always fits.
func (s *Session) WritePackets(packets [][]byte) error {
	if s == nil || s.conn == nil {
		return net.ErrClosed
	}
	total, err := framedBatchSize(packets)
	if s.padBucket > 0 {
		total, err = paddedBatchSize(packets, s.padBucket)
	}
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	if cap(s.wbuf) < total {
		s.wbuf = make([]byte, 0, max(total, maxBatchBytes))
	}
	frame := s.wbuf[:0]
	for _, packet := range packets {
		if s.padBucket > 0 {
			extra := paddingFor(len(packet), s.padBucket)
			frame = binary.BigEndian.AppendUint16(frame, uint16(len(packet)))
			frame = binary.BigEndian.AppendUint16(frame, uint16(extra))
			frame = append(frame, packet...)
			frame = append(frame, make([]byte, extra)...)
			continue
		}
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(packet)))
		frame = append(frame, packet...)
	}
	defer clear(frame)
	err = s.conn.SetWriteDeadline(time.Now().Add(frameTimeout))
	if err == nil {
		err = writeFull(s.conn, frame)
	}
	if err != nil {
		s.Close()
		return err
	}
	// The complete batch has been handed to TLS and must be reported as
	// written. A concurrent close can make clearing the deadline fail after
	// delivery; that ends the session but does not undo this batch.
	s.markActivity()
	if s.conn.SetWriteDeadline(time.Time{}) != nil {
		s.Close()
	}
	return nil
}

// framedSize is the number of bytes an n-byte packet takes in a batch in this
// session's frame format, padding included. Batches must be sized with it.
func (s *Session) framedSize(n int) int {
	if s.padBucket > 0 {
		return PaddedHeaderBytes + n + paddingFor(n, s.padBucket)
	}
	return 2 + n
}

// framedBatchSize bounds the validation work before walking caller-owned
// descriptors. Every valid packet consumes at least three framed bytes.
// Checking before addition also keeps total bounded independently of int size.
func framedBatchSize(packets [][]byte) (int, error) {
	if len(packets) == 0 || len(packets) > maxBatchBytes/3 {
		return 0, ErrPacketSize
	}
	total := 0
	for _, packet := range packets {
		n := len(packet)
		if n == 0 || n > MaxPacket || n+2 > maxBatchBytes-total {
			return 0, ErrPacketSize
		}
		total += n + 2
	}
	return total, nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// setReadIdle is called before the session is transferred to a relay worker.
func (s *Session) setReadIdle(d time.Duration) {
	s.readIdle = d
	if d > 0 && s.activity == nil {
		s.activity = make(chan struct{}, 1)
	}
}

// markActivity coalesces packet-level activity notifications. The watcher
// needs only to know that at least one complete frame moved in either direction.
func (s *Session) markActivity() {
	if s == nil || s.activity == nil {
		return
	}
	select {
	case s.activity <- struct{}{}:
	default:
	}
}

// PaddedBucket is the padded-mode size granularity. 256 bytes hides exact
// inner sizes while bounding the added bytes to under 256 per packet.
const PaddedBucket = 256

// paddingFor rounds a packet up to the next bucket boundary without exceeding
// the padded payload limit. The receiver validates every padding byte is zero.
func paddingFor(n, bucket int) int {
	if bucket <= 0 || n <= 0 {
		return 0
	}
	target := (n + bucket - 1) / bucket * bucket
	if target > MaxPaddedPayload {
		target = MaxPaddedPayload
	}
	return target - n
}

// paddedBatchSize mirrors framedBatchSize for the padded format. A single
// valid packet always fits: MaxPaddedPayload plus its header is below
// maxBatchBytes.
func paddedBatchSize(packets [][]byte, bucket int) (int, error) {
	if len(packets) == 0 || len(packets) > maxBatchBytes/(PaddedHeaderBytes+1) {
		return 0, ErrPacketSize
	}
	total := 0
	for _, packet := range packets {
		n := len(packet)
		if n == 0 || n > MaxPaddedPayload {
			return 0, ErrPacketSize
		}
		framed := PaddedHeaderBytes + n + paddingFor(n, bucket)
		if framed > maxBatchBytes-total {
			return 0, ErrPacketSize
		}
		total += framed
	}
	return total, nil
}
