// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"sync"
	"testing"
)

func TestRelayMetricsSnapshotConcurrent(t *testing.T) {
	var m RelayMetrics
	const workers, iterations = 8, 1000
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				m.udpReadPackets.Add(1)
				m.udpReadBytes.Add(64)
				m.observeQueueDepth(j % (relayQueueDepth + 1))
				_ = m.Snapshot()
			}
		}()
	}
	wg.Wait()
	s := m.Snapshot()
	if s.UDPReadPackets != workers*iterations || s.UDPReadBytes != workers*iterations*64 {
		t.Fatalf("lost concurrent increments: %+v", s)
	}
	if s.QueueDepthHighWater != relayQueueDepth {
		t.Fatalf("queue high-water mark = %d, want %d", s.QueueDepthHighWater, relayQueueDepth)
	}
	if got := (&RelayMetrics{}).Snapshot(); got != (RelayStats{}) {
		t.Fatalf("zero-value snapshot = %+v", got)
	}
}

func TestRelayMetricsSnapshotIncludesUDPQueueOverflowTelemetry(t *testing.T) {
	var m RelayMetrics
	m.udpReceiveQueueTelemetrySupported.Store(true)
	m.udpReceiveQueueTelemetryEnabled.Store(true)
	m.udpReceiveQueueTelemetrySetupFailures.Store(2)
	m.udpReceiveQueueTelemetryParseErrors.Store(3)
	m.udpReceiveQueueDrops.Store(17)
	s := m.Snapshot()
	if !s.UDPReceiveQueueTelemetrySupported || !s.UDPReceiveQueueTelemetryEnabled {
		t.Fatalf("telemetry capability flags missing: %+v", s)
	}
	if s.UDPReceiveQueueTelemetrySetupFailures != 2 || s.UDPReceiveQueueTelemetryParseErrors != 3 || s.UDPReceiveQueueDrops != 17 {
		t.Fatalf("telemetry counters missing: %+v", s)
	}
}
