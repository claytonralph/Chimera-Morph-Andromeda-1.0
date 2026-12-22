// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	h "chimera.dev/controller/telemetry/connectionhealth"
	"chimera.dev/controller/telemetry/diagnostics"
)

var errDiagnosticUnavailable = errors.New("diagnostics unavailable")

// refreshDiagnosticLocked is used after admitted lifecycle operations as well
// as by the background watcher. Errors are advisory, never actuation decisions.
func (a *appServer) refreshDiagnosticLocked(ctx context.Context) error {
	a.lastDiagnosticSuccess = time.Time{}
	if a.closing || a.diagnostics == nil || a.refreshDiagnostics == nil || ctx.Err() != nil {
		return errDiagnosticUnavailable
	}
	started := time.Now()
	if err := a.refreshDiagnostics(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Account for collection latency when deciding whether evidence is fresh.
	a.lastDiagnosticSuccess = started
	return nil
}

// A fresh canonical observation is advisory. Never reuse evidence after an
// unavailable sample, retired connection, terminal lifecycle, or missed poll.
// This helper does not perform backend I/O or authorise operations.
func (a *appServer) currentDiagnosticLocked(s applicationStatus, now time.Time) *h.Snapshot {
	if !s.Active || !s.RuntimeEvidenceAvailable || s.Readiness.Lifecycle != "available" {
		return nil
	}
	if a.diagnostics == nil || a.lastDiagnosticSuccess.IsZero() {
		return nil
	}
	age := now.Sub(a.lastDiagnosticSuccess)
	if age < 0 || age > 6*time.Second {
		return nil
	}
	v, err := a.diagnostics.Snapshot()
	if err != nil {
		return nil
	}
	return &v
}
func (a *appServer) recordLifecycleDiagnostic() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = a.refreshDiagnosticLocked(ctx)
}
func (a *appServer) pollDiagnostic(ctx context.Context) {
	// Local process gauges are independent of a tunnel and share the host
	// observer lifetime. They never participate in connection decisions.
	if a.processResources != nil && ctx.Err() == nil {
		a.processResources.Observe()
	}
	// Do not queue background work behind lifecycle operations.
	if !a.lifecycleMu.TryLock() {
		return
	}
	defer a.lifecycleMu.Unlock()
	_ = a.refreshDiagnosticLocked(ctx)
}

// Collect under the lifecycle lock, but release it before any HTTP writes.
// A slow local downloader must not hold up disconnect or shutdown.
func (a *appServer) captureDiagnostic(ctx context.Context, export bool) (h.Snapshot, []byte, bool, error) {
	// Advisory requests must not queue behind a resource lifecycle operation.
	if !a.lifecycleMu.TryLock() {
		return h.Snapshot{}, nil, false, errDiagnosticUnavailable
	}
	defer a.lifecycleMu.Unlock()
	if a.closing || ctx.Err() != nil {
		return h.Snapshot{}, nil, false, errDiagnosticUnavailable
	}
	if a.diagnostics == nil || a.refreshDiagnostics == nil {
		return h.Snapshot{}, nil, false, errDiagnosticUnavailable
	}
	// The host owns the observation context. Caller cancellation must not leave
	// a partially consumed event stream. Synchronous backend calls can finish
	// after the deadline; the collector rejects the expired sample.
	observe, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	refreshErr := a.refreshDiagnosticLocked(observe)
	if export {
		var buf bytes.Buffer
		if err := a.diagnostics.WriteBundle(&buf); err != nil {
			return h.Snapshot{}, nil, false, errDiagnosticUnavailable
		}
		return h.Snapshot{}, buf.Bytes(), refreshErr == nil, nil
	}
	if refreshErr != nil {
		return h.Snapshot{}, nil, false, errDiagnosticUnavailable
	}
	s, err := a.diagnostics.Snapshot()
	if err != nil {
		return h.Snapshot{}, nil, false, errDiagnosticUnavailable
	}
	return s, nil, true, nil
}

// Diagnostics are independently queried, never part of connect/disconnect or
// protection decisions. The existing loopback host and bearer-token guard is
// mandatory. No profile, key or backend log is exported.
func (a *appServer) diagnosticStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s, _, _, err := a.captureDiagnostic(r.Context(), false)
	if err != nil {
		http.Error(w, "diagnostics unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, s)
}

// Reserve export work independently from the VPN lifecycle. Failed attempts also
// consume the interval, preventing repeated costly refresh/validation requests.
func (a *appServer) admitDiagnosticExport(now time.Time) bool {
	a.diagnosticExportMu.Lock()
	defer a.diagnosticExportMu.Unlock()
	if a.diagnosticExportBusy || now.Before(a.nextDiagnosticExport) {
		return false
	}
	a.diagnosticExportBusy = true
	a.nextDiagnosticExport = now.Add(time.Second)
	return true
}

func (a *appServer) finishDiagnosticExport() {
	a.diagnosticExportMu.Lock()
	defer a.diagnosticExportMu.Unlock()
	a.diagnosticExportBusy = false
}

func (a *appServer) diagnosticExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// An authenticated status request is not consent to export measurements.
	consent := r.Header.Values("X-Chimera-Diagnostic-Consent")
	if len(consent) != 1 || consent[0] != "export" {
		http.Error(w, "diagnostic export consent required", http.StatusForbidden)
		return
	}
	if r.Context().Err() != nil {
		http.Error(w, "diagnostics unavailable", http.StatusServiceUnavailable)
		return
	}
	if !a.admitDiagnosticExport(time.Now()) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "diagnostic export rate limited", http.StatusTooManyRequests)
		return
	}
	defer a.finishDiagnosticExport()
	_, raw, observed, err := a.captureDiagnostic(r.Context(), true)
	if err != nil {
		http.Error(w, "diagnostics unavailable", http.StatusServiceUnavailable)
		return
	}
	// Validate outside the lifecycle lock and publish only a fresh canonical ZIP.
	// Reject malformed data without disclosing raw input or parser diagnostics.
	safe, err := diagnostics.ValidateAndRepackBundle(raw)
	if err != nil || r.Context().Err() != nil {
		http.Error(w, "diagnostics unavailable", http.StatusServiceUnavailable)
		return
	}
	// Historical evidence can aid investigation after a gap, but is labelled
	// unavailable rather than described as current health.
	status := "unavailable"
	if observed {
		status = "observed"
	}
	w.Header().Set("X-Chimera-Diagnostic-Status", status)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="chimera-diagnostics.zip"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(safe)
}
