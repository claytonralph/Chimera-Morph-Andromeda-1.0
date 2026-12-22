// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
// Package processresources composes the existing OS probe and Core resource
// sample. It has no network operations or policy authority.
package processresources

import (
	"time"

	"chimera.dev/resourcemonitor"
	"chimera.dev/resourceprobe"
)

// Read captures the current process's local gauges. Unavailable platform
// measurements are absent, not a measured zero or a healthy observation.
func Read(epoch uint64, elapsed time.Duration) resourcemonitor.Sample {
	return withHandles(resourcemonitor.RuntimeSample(epoch, elapsed), resourceprobe.OpenHandles)
}

func withHandles(s resourcemonitor.Sample, probe func() (uint64, error)) resourcemonitor.Sample {
	s.Gauges[resourcemonitor.OpenHandles] = resourcemonitor.Gauge{}
	if probe != nil {
		if n, err := probe(); err == nil {
			s.Gauges[resourcemonitor.OpenHandles] = resourcemonitor.Gauge{Value: n, Present: true}
		}
	}
	return s
}

// HandleCount projects the optional gauge into the existing recorder's JSON
// representation without losing the distinction between absent and zero.
func HandleCount(s resourcemonitor.Sample) *uint64 {
	g := s.Gauges[resourcemonitor.OpenHandles]
	if !g.Present {
		return nil
	}
	return &g.Value
}
