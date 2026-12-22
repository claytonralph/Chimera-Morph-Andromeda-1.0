// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// ClientWorker is a single admitted transport generation, suitable for a future
// managed-carrier adapter. It never reconnects or falls back implicitly. The
// controller must close its protection gate before replacement and await Done.
// Its context owns the whole lifetime, not merely startup.
type ClientWorker struct {
	cancel  context.CancelFunc
	session *Session
	udp     *net.UDPConn
	done    chan struct{}
	running atomic.Bool
	err     error // published only by closing done
	metrics RelayMetrics
}

// StartClientMode is StartClient with an explicit frame format. padded must
// match the server's ListenerConfig.Padded; a mismatch fails the handshake.
func StartClientMode(ctx context.Context, address, serverName string, cert tls.Certificate, roots *x509.CertPool, endpoint Endpoint, readIdle time.Duration, padded bool) (*ClientWorker, error) {
	return startClientWorker(ctx, endpoint, readIdle, func(ctx context.Context) (*Session, error) {
		return dialMode(ctx, address, serverName, cert, roots, padded)
	})
}

// StartClientDoor is StartClientMode for a disguised listener (see door.go):
// site holds the website certificate the server shows, device is the
// credential that signs the knock. padded must match the server.
func StartClientDoor(ctx context.Context, address, serverName string, device tls.Certificate, site *x509.CertPool, endpoint Endpoint, readIdle time.Duration, padded bool) (*ClientWorker, error) {
	return startClientWorker(ctx, endpoint, readIdle, func(ctx context.Context) (*Session, error) {
		return dialDoor(ctx, address, serverName, device, site, padded)
	})
}

func startClientWorker(ctx context.Context, endpoint Endpoint, readIdle time.Duration, dial func(context.Context) (*Session, error)) (*ClientWorker, error) {
	if ctx == nil {
		return nil, errors.New("tlsbridge: client worker context required")
	}
	if readIdle <= 0 || readIdle > 24*time.Hour || !endpoint.valid() {
		return nil, errors.New("tlsbridge: invalid client endpoint or read idle limit")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	s, err := dial(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	udp, err := endpoint.dialContext(ctx)
	if err != nil {
		s.Close()
		cancel()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		udp.Close()
		s.Close()
		cancel()
		return nil, err
	}
	s.setReadIdle(readIdle)
	w := &ClientWorker{cancel: cancel, session: s, udp: udp, done: make(chan struct{})}
	w.running.Store(true)
	go func() {
		defer close(w.done)
		defer cancel()
		w.err = RelayWithMetrics(ctx, s, udp, &w.metrics)
		w.running.Store(false)
	}()
	return w, nil
}

// Wait joins both forwarding directions and returns the terminal result.
func (w *ClientWorker) Wait() error { <-w.done; return w.err }

// Close interrupts both socket directions and joins the worker. It is safe to
// call concurrently. A nil result confirms local termination, not firewall state.
func (w *ClientWorker) Close() error {
	w.cancel()
	w.session.Close()
	w.udp.Close()
	<-w.done
	return nil
}
