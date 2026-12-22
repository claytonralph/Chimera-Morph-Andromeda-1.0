// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
package quicbridge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// At most 512 wire datagrams per authenticated session (32 server sessions).
// Never block the HTTP/3 reader on UDP writes or queue capacity.
const masqueRXCapacity = 512

var errMasqueRXStale = errors.New("HTTP/3 queued packet has stale destination")

type masqueRXPacket struct {
	data []byte
	dest *net.UDPAddr
}
type masqueRXCounters struct {
	enqueued, overflow, abandoned, forwarded, writeErrors, invalid, stale, highWater atomic.Uint64
	depth                                                                            atomic.Int64
	reassemblyEvicted                                                                atomic.Uint64
}

// MASQUERXStats counts Chimera-side receive events only. Upstream library
// queue drops and network loss are not observable here. Forwarded counts
// logical UDP packets; enqueued and overflow count wire datagrams.
// Abandoned counts discarded wire datagrams or already assembled packets;
// it is not a complete network loss total. QueueDepth is a concurrent aggregate
// sample (including an in-progress offer); HighWater is sampled per session.
type MASQUERXStats struct {
	Enqueued          uint64 `json:"enqueued"`
	Overflow          uint64 `json:"overflow"`
	Abandoned         uint64 `json:"abandoned"`
	Forwarded         uint64 `json:"forwarded"`
	WriteErrors       uint64 `json:"write_errors"`
	Invalid           uint64 `json:"invalid"`
	Stale             uint64 `json:"stale"`
	HighWater         uint64 `json:"high_water"`
	QueueDepth        int64  `json:"queue_depth"`
	ReassemblyEvicted uint64 `json:"reassembly_evicted"`
}

func (s *masqueRXCounters) snapshot() MASQUERXStats {
	return MASQUERXStats{s.enqueued.Load(), s.overflow.Load(), s.abandoned.Load(), s.forwarded.Load(), s.writeErrors.Load(), s.invalid.Load(), s.stale.Load(), s.highWater.Load(), s.depth.Load(), s.reassemblyEvicted.Load()}
}
func (s *MASQUEServer) ReceiveStats() MASQUERXStats { return s.rxStats.snapshot() }
func (c *MASQUEClient) ReceiveStats() MASQUERXStats { return c.rxStats.snapshot() }

type masqueRXQueue struct {
	packets chan masqueRXPacket
	stats   *masqueRXCounters
}

func newMasqueRXQueue(stats *masqueRXCounters) *masqueRXQueue {
	return &masqueRXQueue{make(chan masqueRXPacket, masqueRXCapacity), stats}
}

// ReceiveDatagram transfers ownership of its buffer; no copy or reuse here.
func (q *masqueRXQueue) offer(p masqueRXPacket) {
	q.stats.depth.Add(1)
	select {
	case q.packets <- p:
		q.stats.enqueued.Add(1)
		n := uint64(len(q.packets))
		for old := q.stats.highWater.Load(); n > old; old = q.stats.highWater.Load() {
			if q.stats.highWater.CompareAndSwap(old, n) {
				break
			}
		}
	default:
		q.stats.depth.Add(-1)
		q.stats.overflow.Add(1)
	}
}

// Called only once both producer and consumer have stopped.
func (q *masqueRXQueue) discard() {
	for {
		select {
		case <-q.packets:
			q.stats.depth.Add(-1)
			q.stats.abandoned.Add(1)
		default:
			return
		}
	}
}
func (q *masqueRXQueue) forward(ctx context.Context, large, adaptive bool, write func([]masqueRXPacket) (int, error)) error {
	var legacy masqueAssembler
	var modern masqueAdaptiveAssembler
	var dest *net.UDPAddr
	var batch [masqueRXBatchSize]masqueRXPacket
	for {
		if ctx.Err() != nil {
			return nil
		}
		var p masqueRXPacket
		select {
		case <-ctx.Done():
			return nil
		case p = <-q.packets:
			q.stats.depth.Add(-1)
		}
		n := 0
		// Drain only already-queued data. Never delay a sparse flow for batching.
		for i := 0; i < masqueRXBatchSize; i++ {
			if ctx.Err() != nil {
				q.stats.abandoned.Add(uint64(n + 1))
				return nil
			}
			if p.dest != dest {
				legacy = masqueAssembler{}
				modern = masqueAdaptiveAssembler{}
				dest = p.dest
			}
			complete := true
			if large {
				var err error
				if adaptive {
					before := modern.evicted
					p.data, complete, err = modern.accept(p.data, time.Now())
					if modern.evicted != before {
						q.stats.reassemblyEvicted.Add(modern.evicted - before)
					}
				} else {
					before := legacy.evicted
					p.data, complete, err = legacy.accept(p.data, time.Now())
					if legacy.evicted != before {
						q.stats.reassemblyEvicted.Add(legacy.evicted - before)
					}
				}
				if err != nil {
					q.stats.invalid.Add(1)
					complete = false
				}
			}
			if complete {
				batch[n] = p
				n++
			}
			if i == masqueRXBatchSize-1 {
				break
			}
			select {
			case p = <-q.packets:
				q.stats.depth.Add(-1)
				continue
			default:
			}
			break
		}
		if err := q.writeBatch(ctx, batch[:n], write); err != nil {
			return err
		}
		clear(batch[:n])
	}
}
func (q *masqueRXQueue) writeBatch(ctx context.Context, p []masqueRXPacket, write func([]masqueRXPacket) (int, error)) error {
	for len(p) > 0 {
		if ctx.Err() != nil {
			q.stats.abandoned.Add(uint64(len(p)))
			return nil
		}
		n, err := write(p)
		if n < 0 || n > len(p) {
			return errors.New("HTTP/3 UDP writer returned invalid count")
		}
		q.stats.forwarded.Add(uint64(n))
		p = p[n:]
		if err == nil {
			if n == 0 {
				err = io.ErrNoProgress
			} else {
				continue
			}
		}
		if ctx.Err() != nil {
			q.stats.abandoned.Add(uint64(len(p)))
			return nil
		}
		if errors.Is(err, errMasqueRXStale) && len(p) > 0 {
			q.stats.stale.Add(1)
			p = p[1:]
			continue
		}
		q.stats.writeErrors.Add(1)
		if len(p) > 0 && p[0].dest == nil && isUDPRefused(err) {
			p = p[1:]
			continue
		}
		q.stats.abandoned.Add(uint64(len(p)))
		return err
	}
	return nil
}
