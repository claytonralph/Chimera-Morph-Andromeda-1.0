// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
package quicbridge

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

type masqueConnKey struct{}

const masqueSlowSend = time.Millisecond

type masqueTXCounters struct {
	calls, accepted, errors, slow, totalNS, maxNS atomic.Uint64
	inflight                                      atomic.Int64
}

// MASQUETXStats measures wire-datagram API calls, including heartbeat and
// fragmentation. Accepted means enqueued by quic-go, not delivered to a peer.
// SlowCalls measures wall-clock duration, not exclusively congestion wait.
type MASQUETXStats struct {
	Calls     uint64 `json:"calls"`
	Accepted  uint64 `json:"accepted"`
	Errors    uint64 `json:"errors"`
	SlowCalls uint64 `json:"slow_calls"`
	TotalNS   uint64 `json:"total_ns"`
	MaxNS     uint64 `json:"max_ns"`
	InFlight  int64  `json:"in_flight"`
}

// quic-go's SendDatagram can block on a connection-wide queue, with no
// request context. Abort the connection if cancellation races an active send.
// Other streams sharing that connection may also close; fail closed rather
// than retain a cancelled tunnel indefinitely. Idle cancellation does not
// close unrelated streams. No goroutine is created per datagram.
type masqueSessionSender struct {
	ctx    context.Context
	target masqueDatagramSender
	stats  *masqueTXCounters
	mu     sync.Mutex
	active int
}

func newMasqueSessionSender(ctx context.Context, target masqueDatagramSender, stats *masqueTXCounters, abort func()) (*masqueSessionSender, func() bool) {
	s := &masqueSessionSender{ctx: ctx, target: target, stats: stats}
	stop := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		active := s.active > 0
		s.mu.Unlock()
		if active {
			abort()
		}
	})
	return s, stop
}
func (s *masqueSessionSender) SendDatagram(p []byte) error {
	s.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.active++
	s.mu.Unlock()
	s.stats.calls.Add(1)
	s.stats.inflight.Add(1)
	start := time.Now()
	err := s.target.SendDatagram(p)
	ns := uint64(time.Since(start))
	s.stats.totalNS.Add(ns)
	if ns >= uint64(masqueSlowSend) {
		s.stats.slow.Add(1)
	}
	for old := s.stats.maxNS.Load(); ns > old; old = s.stats.maxNS.Load() {
		if s.stats.maxNS.CompareAndSwap(old, ns) {
			break
		}
	}
	if err != nil {
		s.stats.errors.Add(1)
	} else {
		s.stats.accepted.Add(1)
	}
	s.stats.inflight.Add(-1)
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
	return err
}
func watchMasqueHeartbeat(ctx context.Context, interval, deadline time.Duration, last func() time.Time, expired func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			if time.Since(last()) > deadline {
				expired()
				return
			}
		}
	}
}
