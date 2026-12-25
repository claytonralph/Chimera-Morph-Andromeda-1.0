// SPDX-License-Identifier: Apache-2.0

package resourcemonitor

import (
	"runtime"
	"time"
)

// RuntimeSample reads Go process gauges only. HeapAlloc is not RSS and may
// fluctuate with GC. No GC is forced. Handle counts are supplied by the platform.
func RuntimeSample(epoch uint64, elapsed time.Duration) Sample {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	s := Sample{Epoch: epoch, Elapsed: elapsed}
	s.Gauges[HeapBytes] = Gauge{Value: m.HeapAlloc, Present: true}
	s.Gauges[Goroutines] = Gauge{Value: uint64(runtime.NumGoroutine()), Present: true}
	return s
}
