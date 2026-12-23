// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

// udpRefused reports the ICMP port-unreachable error a connected UDP socket
// returns after its fixed local peer briefly stopped listening (backend
// restart, worker recovery). The peer address is fixed, so this is a
// transient local condition: the packet is dropped and the authenticated
// session continues, matching the QUIC and HTTP/3 relays (isUDPRefused).
func udpRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }

const (
	relayQueueDepth   = 64 // packets between the UDP reader and the TLS writer
	relayBatchPackets = 64 // packets per coalesced write
)

type relayPacket struct {
	buf *[MaxPacket + 1]byte
	n   int
}

var relayPool = sync.Pool{New: func() any { return new([MaxPacket + 1]byte) }}

// releaseRelayPacket wipes the used ciphertext before returning its backing
// buffer to the shared pool. Invalid lengths conservatively wipe the whole
// buffer. The caller must relinquish the packet after this call.
func releaseRelayPacket(p relayPacket) {
	if p.buf == nil {
		return
	}
	if p.n > 0 && p.n <= len(p.buf) {
		clear(p.buf[:p.n])
	} else if p.n < 0 || p.n > len(p.buf) {
		clear(p.buf[:])
	}
	relayPool.Put(p.buf)
}

// RelayWithMetrics is Relay with optional concurrency-safe forwarding and
// queue-pressure telemetry. Metrics are diagnostic only and never affect
// admission, forwarding, retries or shutdown decisions.
func RelayWithMetrics(ctx context.Context, session *Session, udp *net.UDPConn, metrics *RelayMetrics) error {
	if session != nil {
		defer session.Close()
	}
	if udp != nil {
		defer udp.Close()
	}
	if session == nil || session.conn == nil || udp == nil {
		return errors.New("tlsbridge: session and UDP socket required")
	}
	if ctx == nil {
		return errors.New("tlsbridge: relay context required")
	}
	local, lok := udp.LocalAddr().(*net.UDPAddr)
	remote, rok := udp.RemoteAddr().(*net.UDPAddr)
	if !lok || !rok || !local.IP.IsLoopback() || !remote.IP.IsLoopback() || remote.Port == 0 {
		return errors.New("tlsbridge: connected loopback UDP endpoints required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Managed idle policy measures complete packet activity in either
	// direction. Disable the older read-only deadline while the relay owns
	// the session; partial frames remain bounded by frameTimeout.
	idle := session.readIdle
	session.readIdle = 0
	if idle > 0 && session.activity == nil {
		session.activity = make(chan struct{}, 1)
	}
	stop := context.AfterFunc(ctx, func() { session.Close(); udp.Close() })
	defer stop()
	var queueReader *udpQueueReader
	if metrics != nil {
		var supported, enabled bool
		var telemetrySetupErr error
		queueReader, supported, enabled, telemetrySetupErr = newUDPQueueReader(udp)
		metrics.udpReceiveQueueTelemetrySupported.Store(supported)
		metrics.udpReceiveQueueTelemetryEnabled.Store(enabled)
		if telemetrySetupErr != nil {
			metrics.udpReceiveQueueTelemetrySetupFailures.Add(1)
		}
	}
	// UDP -> TLS: a reader feeds a small bounded queue; the writer sends the
	// first queued packet plus whatever else is already waiting (never waits
	// for more) as one TLS write. This adds no latency and, under load, cuts
	// TLS records, deadline updates and system calls per packet.
	workers := 3
	if idle > 0 {
		workers++
	}
	results := make(chan error, workers)
	quit := make(chan struct{})
	queue := make(chan relayPacket, relayQueueDepth)
	go func() {
		defer close(queue)
		for {
			p := relayPool.Get().(*[MaxPacket + 1]byte)
			var n int
			var err error
			if queueReader != nil {
				var drops uint64
				var telemetryErr error
				n, drops, telemetryErr, err = queueReader.read(p[:])
				if drops > 0 {
					metrics.udpReceiveQueueDrops.Add(drops)
				}
				if telemetryErr != nil {
					metrics.udpReceiveQueueTelemetryParseErrors.Add(1)
				}
			} else {
				n, err = udp.Read(p[:])
			}
			if err != nil && udpRefused(err) && ctx.Err() == nil {
				if metrics != nil {
					metrics.udpReadRefused.Add(1)
				}
				releaseRelayPacket(relayPacket{buf: p, n: n})
				continue
			}
			if err == nil && (n == 0 || n > MaxPacket) {
				err = ErrPacketSize
			}
			if err == nil && metrics != nil {
				metrics.udpReadPackets.Add(1)
				metrics.udpReadBytes.Add(uint64(n))
			}
			if err == nil {
				err = ctx.Err()
			}
			if err != nil {
				releaseRelayPacket(relayPacket{buf: p, n: n})
				results <- err
				return
			}
			var blockedAt time.Time
			depth := len(queue)
			if metrics != nil && depth == cap(queue) {
				metrics.queueSaturationEvents.Add(1)
				blockedAt = time.Now()
			}
			if metrics != nil {
				metrics.observeQueueDepth(depth)
			}
			select {
			case queue <- relayPacket{buf: p, n: n}:
				if metrics != nil {
					metrics.observeQueueDepth(len(queue))
					if !blockedAt.IsZero() {
						blocked := time.Since(blockedAt)
						if blocked > 0 {
							metrics.queueBlockedNanos.Add(uint64(blocked))
						}
					}
				}
			case <-quit:
				releaseRelayPacket(relayPacket{buf: p, n: n})
				results <- net.ErrClosed
				return
			}
		}
	}()
	go func() {
		batch := make([][]byte, 0, relayBatchPackets)
		held := make([]relayPacket, 0, relayBatchPackets)
		release := func() {
			for _, p := range held {
				releaseRelayPacket(p)
			}
			held, batch = held[:0], batch[:0]
		}
		// Drain any queued packets on every exit, including write failure.
		// Relay closes UDP after receiving the worker result, which releases
		// the reader and closes queue before this drain completes.
		defer func() {
			release()
			for p := range queue {
				releaseRelayPacket(p)
			}
		}()
		for {
			var first relayPacket
			var ok bool
			select {
			case first, ok = <-queue:
			case <-quit:
				release()
				results <- net.ErrClosed
				return
			}
			if !ok {
				release()
				results <- net.ErrClosed
				return
			}
			batch = append(batch, first.buf[:first.n])
			held = append(held, first)
			size := session.framedSize(first.n)
		drain:
			for len(batch) < relayBatchPackets {
				select {
				case p, more := <-queue:
					if !more {
						break drain
					}
					framed := session.framedSize(p.n)
					if size+framed > maxBatchBytes {
						// Keep it for the next write rather than exceed one record.
						err := ctx.Err()
						if err == nil {
							err = session.WritePackets(batch)
							if err == nil && metrics != nil {
								metrics.tlsWriteBatches.Add(1)
								metrics.tlsWritePackets.Add(uint64(len(batch)))
								for _, packet := range batch {
									metrics.tlsWriteBytes.Add(uint64(len(packet)))
								}
							}
						}
						release()
						if err != nil {
							releaseRelayPacket(p)
							results <- err
							return
						}
						size = 0
					}
					batch = append(batch, p.buf[:p.n])
					held = append(held, p)
					size += framed
				default:
					break drain
				}
			}
			err := ctx.Err()
			if err == nil {
				err = session.WritePackets(batch)
				if err == nil && metrics != nil {
					metrics.tlsWriteBatches.Add(1)
					metrics.tlsWritePackets.Add(uint64(len(batch)))
					for _, packet := range batch {
						metrics.tlsWriteBytes.Add(uint64(len(packet)))
					}
				}
			}
			release()
			if err != nil {
				results <- err
				return
			}
		}
	}()
	if idle > 0 {
		go func() {
			timer := time.NewTimer(idle)
			defer timer.Stop()
			for {
				select {
				case <-quit:
					results <- net.ErrClosed
					return
				case <-ctx.Done():
					results <- ctx.Err()
					return
				case <-session.activity:
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(idle)
				case <-timer.C:
					// A packet may have completed at the deadline while both
					// select cases became ready. Consume one pending activity
					// notification before declaring the generation idle.
					select {
					case <-session.activity:
						timer.Reset(idle)
					default:
						results <- ErrSessionIdle
						return
					}
				}
			}
		}()
	}
	go func() {
		var buf [MaxPacket]byte
		for {
			n, err := session.ReadPacket(buf[:])
			if err != nil {
				results <- err
				return
			}
			if metrics != nil {
				metrics.tlsReadPackets.Add(1)
				metrics.tlsReadBytes.Add(uint64(n))
			}
			if err = ctx.Err(); err != nil {
				results <- err
				return
			}
			written, err := udp.Write(buf[:n])
			if err != nil && udpRefused(err) {
				if metrics != nil {
					metrics.udpWriteRefused.Add(1)
				}
				continue // dropped: the fixed local peer is not listening right now
			}
			if err == nil && written == n && metrics != nil {
				metrics.udpWritePackets.Add(1)
				metrics.udpWriteBytes.Add(uint64(n))
			}
			if err == nil && written != n {
				err = io.ErrShortWrite
			}
			if err != nil {
				results <- err
				return
			}
		}
	}()
	first := <-results
	close(quit)
	session.Close()
	udp.Close()
	for i := 1; i < workers; i++ {
		<-results
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return first
}
