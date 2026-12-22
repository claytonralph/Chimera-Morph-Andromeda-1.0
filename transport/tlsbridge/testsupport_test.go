// SPDX-License-Identifier: Apache-2.0

// Entry points the tests drive. They live in a test file so they are not
// part of the shipped binaries.

package tlsbridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

// StartClient authenticates the remote and receives the admission acknowledgement
// before opening the local UDP socket. Thus no local datagram can be queued in
// this generation during the TLS handshake. If the local bind fails, the
// authenticated session is closed, never returned as ready. Credentials must be
// immutable. Fixed local ports do not protect against late external datagrams
// arriving after a subsequent generation binds; the controller owns that fence.
func StartClient(ctx context.Context, address, serverName string, cert tls.Certificate, roots *x509.CertPool, endpoint Endpoint, readIdle time.Duration) (*ClientWorker, error) {
	return StartClientMode(ctx, address, serverName, cert, roots, endpoint, readIdle, false)
}

// Running reports local worker liveness, NOT recent traffic or a leak check.
func (w *ClientWorker) Running() bool { return w.running.Load() && !w.session.closed.Load() }

func (w *ClientWorker) Done() <-chan struct{} { return w.done }

// LocalAddr returns the reserved socket address for diagnostic use only.
func (w *ClientWorker) LocalAddr() net.Addr { return w.udp.LocalAddr() }

// Stats returns forwarding and queue-pressure counters for this generation.
func (w *ClientWorker) Stats() RelayStats {
	if w == nil {
		return RelayStats{}
	}
	return w.metrics.Snapshot()
}

// Relay bridges one authenticated session to one already connected, fixed
// loopback UDP socket. It owns both handles, including on validation failure.
// No destination is supplied by the remote peer. No buffering survives close.
// The caller must enforce exclusive endpoint ownership before invoking Relay.
func Relay(ctx context.Context, session *Session, udp *net.UDPConn) error {
	return RelayWithMetrics(ctx, session, udp, nil)
}

// Dial connects only to the caller-supplied address. Standard CA and hostname
// checks are mandatory. The authenticated server must acknowledge admission.
func Dial(ctx context.Context, address, serverName string, cert tls.Certificate, roots *x509.CertPool) (*Session, error) {
	return dialMode(ctx, address, serverName, cert, roots, false)
}

// WritePacket sends one bounded packet. It does not imply remote delivery.
func (s *Session) WritePacket(packet []byte) error {
	return s.WritePackets([][]byte{packet})
}
