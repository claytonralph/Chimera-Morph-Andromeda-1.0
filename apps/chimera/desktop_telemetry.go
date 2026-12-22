// SPDX-License-Identifier: Apache-2.0

package main

import (
	"time"

	"chimera.dev/controller/telemetry/connectionhealth"
	"chimera.dev/controller/telemetry/sessiondiag"
)

// Log and diagnostic retention of the desktop app.
const (
	desktopLogCapacity        = 500
	desktopDiagnosticCapacity = 512
)

// composeDesktopTelemetry builds the log store and diagnostic collector.
// Health timing and evidence thresholds are fixed.
func composeDesktopTelemetry() (*LogStore, *sessiondiag.Collector, error) {
	collector, err := sessiondiag.NewCollector(connectionhealth.Config{Freshness: 15 * time.Second, RequiredSuccesses: 2}, desktopDiagnosticCapacity)
	if err != nil {
		return nil, nil, err
	}
	return NewLogStore(desktopLogCapacity), collector, nil
}
