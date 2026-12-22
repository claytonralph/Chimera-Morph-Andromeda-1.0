// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import "sync/atomic"

// RelayStats is a point-in-time snapshot of packet forwarding and queue
// pressure. QueueDepthHighWater is the maximum buffered channel depth observed
// by the producer. QueueSaturationEvents counts observations of a full queue; it
// is not a packet-drop counter because the relay blocks the UDP reader until
// queue capacity becomes available.
type RelayStats struct {
	UDPReadPackets                        uint64
	UDPReadBytes                          uint64
	UDPWritePackets                       uint64
	UDPWriteBytes                         uint64
	UDPReadRefused                        uint64
	UDPWriteRefused                       uint64
	TLSReadPackets                        uint64
	TLSReadBytes                          uint64
	TLSWriteBatches                       uint64
	TLSWritePackets                       uint64
	TLSWriteBytes                         uint64
	QueueDepthHighWater                   int64
	QueueSaturationEvents                 uint64
	QueueBlockedNanos                     uint64
	UDPReceiveQueueTelemetrySupported     bool
	UDPReceiveQueueTelemetryEnabled       bool
	UDPReceiveQueueTelemetrySetupFailures uint64
	UDPReceiveQueueTelemetryParseErrors   uint64
	UDPReceiveQueueDrops                  uint64
}

// RelayMetrics is a zero-value-ready, concurrency-safe accumulator. Pass one
// instance to RelayWithMetrics for one relay or share one across the two
// generations owned by a listener. Snapshot never resets counters.
type RelayMetrics struct {
	udpReadPackets                        atomic.Uint64
	udpReadBytes                          atomic.Uint64
	udpWritePackets                       atomic.Uint64
	udpWriteBytes                         atomic.Uint64
	udpReadRefused                        atomic.Uint64
	udpWriteRefused                       atomic.Uint64
	tlsReadPackets                        atomic.Uint64
	tlsReadBytes                          atomic.Uint64
	tlsWriteBatches                       atomic.Uint64
	tlsWritePackets                       atomic.Uint64
	tlsWriteBytes                         atomic.Uint64
	queueDepthHighWater                   atomic.Int64
	queueSaturationEvents                 atomic.Uint64
	queueBlockedNanos                     atomic.Uint64
	udpReceiveQueueTelemetrySupported     atomic.Bool
	udpReceiveQueueTelemetryEnabled       atomic.Bool
	udpReceiveQueueTelemetrySetupFailures atomic.Uint64
	udpReceiveQueueTelemetryParseErrors   atomic.Uint64
	udpReceiveQueueDrops                  atomic.Uint64
}

// Snapshot returns a consistent-enough diagnostic view of independently
// updated atomic counters. It is not a transactional packet accounting record.
func (m *RelayMetrics) Snapshot() RelayStats {
	if m == nil {
		return RelayStats{}
	}
	return RelayStats{
		UDPReadPackets: m.udpReadPackets.Load(), UDPReadBytes: m.udpReadBytes.Load(),
		UDPWritePackets: m.udpWritePackets.Load(), UDPWriteBytes: m.udpWriteBytes.Load(),
		UDPReadRefused: m.udpReadRefused.Load(), UDPWriteRefused: m.udpWriteRefused.Load(),
		TLSReadPackets: m.tlsReadPackets.Load(), TLSReadBytes: m.tlsReadBytes.Load(),
		TLSWriteBatches: m.tlsWriteBatches.Load(), TLSWritePackets: m.tlsWritePackets.Load(), TLSWriteBytes: m.tlsWriteBytes.Load(),
		QueueDepthHighWater: m.queueDepthHighWater.Load(), QueueSaturationEvents: m.queueSaturationEvents.Load(),
		QueueBlockedNanos:                     m.queueBlockedNanos.Load(),
		UDPReceiveQueueTelemetrySupported:     m.udpReceiveQueueTelemetrySupported.Load(),
		UDPReceiveQueueTelemetryEnabled:       m.udpReceiveQueueTelemetryEnabled.Load(),
		UDPReceiveQueueTelemetrySetupFailures: m.udpReceiveQueueTelemetrySetupFailures.Load(),
		UDPReceiveQueueTelemetryParseErrors:   m.udpReceiveQueueTelemetryParseErrors.Load(),
		UDPReceiveQueueDrops:                  m.udpReceiveQueueDrops.Load(),
	}
}

func (m *RelayMetrics) observeQueueDepth(depth int) {
	if m == nil {
		return
	}
	for old := m.queueDepthHighWater.Load(); int64(depth) > old; old = m.queueDepthHighWater.Load() {
		if m.queueDepthHighWater.CompareAndSwap(old, int64(depth)) {
			return
		}
	}
}
