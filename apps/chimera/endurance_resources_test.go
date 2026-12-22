// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"encoding/json"
	"strings"
	"testing"

	"chimera.dev/chimeraapp/internal/processresources"
	"chimera.dev/resourcemonitor"
)

func TestEnduranceHandleGaugeAvailability(t *testing.T) {
	for _, tt := range []struct {
		name  string
		gauge resourcemonitor.Gauge
	}{{"unavailable", resourcemonitor.Gauge{}}, {"zero", resourcemonitor.Gauge{Present: true}}, {"count", resourcemonitor.Gauge{Value: 42, Present: true}}} {
		t.Run(tt.name, func(t *testing.T) {
			var s resourcemonitor.Sample
			s.Gauges[resourcemonitor.OpenHandles] = tt.gauge
			x := enduranceSample{OpenHandles: processresources.HandleCount(s)}
			b, err := json.Marshal(x)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "process_open_handles") != tt.gauge.Present {
				t.Fatal(string(b))
			}
			if tt.gauge.Present && (x.OpenHandles == nil || *x.OpenHandles != tt.gauge.Value) {
				t.Fatal(x.OpenHandles)
			}
		})
	}
}
