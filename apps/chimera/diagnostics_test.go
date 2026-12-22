// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"chimera.dev/awgadapter"
	c "chimera.dev/contracts"
	h "chimera.dev/controller/telemetry/connectionhealth"
	"chimera.dev/controller/telemetry/diagnostics"
	"chimera.dev/controller/telemetry/sessiondiag"
)

type diagnosticSource struct{ err error }

func (s *diagnosticSource) Capabilities() c.Capabilities {
	return c.Capabilities{Supported: c.CapabilityEvents}
}
func (s *diagnosticSource) Events(_ context.Context, g c.Generation, after uint64) ([]c.Event, error) {
	if s.err != nil {
		return nil, s.err
	}
	if after == 0 {
		return []c.Event{{Generation: g, Sequence: 1, Kind: c.EventStarted, State: c.StateInitialised}}, nil
	}
	return nil, nil
}
func (s *diagnosticSource) Health(_ context.Context, g c.Generation) (c.Health, error) {
	return c.Health{Generation: g, State: c.StateAuthenticated, CountersAvailable: true, LocalRXBytes: 999}, nil
}
func TestDiagnosticsAPIProtectionAndUnavailableExport(t *testing.T) {
	o, e := sessiondiag.NewCollector(h.Config{Freshness: time.Minute, RequiredSuccesses: 2}, 32)
	if e != nil {
		t.Fatal(e)
	}
	src := &diagnosticSource{}
	a := &appServer{origin: "http://127.0.0.1:12345", token: strings.Repeat("d", 64), diagnostics: o, refreshDiagnostics: func(ctx context.Context) error { return o.Observe(ctx, 1, src) }}
	call := func(method, path, host, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+host+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Origin", a.origin)
		r.Header.Set("X-Chimera-Diagnostic-Consent", "export")
		w := httptest.NewRecorder()
		handler := a.diagnosticStatus
		if strings.HasSuffix(path, "/export") {
			handler = a.diagnosticExport
		}
		a.authorized(handler)(w, r)
		return w
	}
	if w := call("GET", "/api/diagnostics", "127.0.0.1:12345", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := call("GET", "/api/diagnostics/export", "external.invalid", a.token); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("POST", "/api/diagnostics", "127.0.0.1:12345", a.token); w.Code != 405 {
		t.Fatal(w.Code)
	}
	w := call("GET", "/api/diagnostics", "127.0.0.1:12345", a.token)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "initialising") || strings.Contains(w.Body.String(), "dataplane_operational") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Body.String())
	}
	src.err = errors.New("secret raw error")
	w = call("GET", "/api/diagnostics", "127.0.0.1:12345", a.token)
	if w.Code != 503 || strings.Contains(w.Body.String(), "secret") {
		t.Fatal(w.Code, w.Body.String())
	}
	w = call("GET", "/api/diagnostics/export", "127.0.0.1:12345", a.token)
	if w.Code != 200 || w.Header().Get("X-Chimera-Diagnostic-Status") != "unavailable" {
		t.Fatal(w.Code, w.Header())
	}
	z, e := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if e != nil || len(z.File) != 1 || z.File[0].Name != "diagnostics.json" {
		t.Fatal(e)
	}
	safe, err := diagnostics.ValidateAndRepackBundle(w.Body.Bytes())
	if err != nil || !bytes.Equal(safe, w.Body.Bytes()) {
		t.Fatal("export is not canonical", err)
	}
	if w := call("GET", "/api/diagnostics/export", "127.0.0.1:12345", a.token); w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Fatal(w.Code)
	}
	a.nextDiagnosticExport = time.Time{}
	a.closing = true
	if w := call("GET", "/api/diagnostics/export", "127.0.0.1:12345", a.token); w.Code != 503 {
		t.Fatal(w.Code)
	}
}

func TestDiagnosticExportConsentAndAdmission(t *testing.T) {
	a := &appServer{origin: "http://127.0.0.1:12345", token: strings.Repeat("d", 64)}
	r := httptest.NewRequest("GET", a.origin+"/api/diagnostics/export", nil)
	r.Header.Set("Authorization", "Bearer "+a.token)
	w := httptest.NewRecorder()
	a.authorized(a.diagnosticExport)(w, r)
	if w.Code != 403 || !a.nextDiagnosticExport.IsZero() {
		t.Fatal(w.Code)
	}
	now := time.Now()
	const n = 32
	admitted := make(chan bool, n)
	for i := 0; i < n; i++ {
		go func() { admitted <- a.admitDiagnosticExport(now) }()
	}
	count := 0
	for i := 0; i < n; i++ {
		if <-admitted {
			count++
		}
	}
	if count != 1 || a.admitDiagnosticExport(now.Add(time.Hour)) {
		t.Fatal("parallel export admitted", count)
	}
	a.finishDiagnosticExport()
	if a.admitDiagnosticExport(now.Add(time.Millisecond)) || !a.admitDiagnosticExport(now.Add(time.Second)) {
		t.Fatal(count)
	}
}

func TestBackgroundDiagnosticDoesNotQueueBehindLifecycle(t *testing.T) {
	a := &appServer{}
	a.lifecycleMu.Lock()
	done := make(chan struct{})
	go func() { a.pollDiagnostic(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("background observation queued behind lifecycle")
	}
	a.lifecycleMu.Unlock()
}

func TestApplicationHealthUsesLifecycleObservation(t *testing.T) {
	o, err := sessiondiag.NewCollector(h.Config{Freshness: time.Minute, RequiredSuccesses: 2}, 32)
	if err != nil {
		t.Fatal(err)
	}
	src := &diagnosticSource{}
	polls := 0
	a := &appServer{diagnostics: o, refreshDiagnostics: func(ctx context.Context) error {
		polls++
		return o.Observe(ctx, 1, src)
	}}
	s := describeApplicationStatus(awgadapter.Status{Active: true, RuntimeEvidenceAvailable: true, ConnectionState: "connected", Carrier: awgadapter.CarrierStatus{Running: true}}, false, true)
	if a.currentDiagnosticLocked(s, time.Now()) != nil {
		t.Fatal("unobserved health published")
	}
	if err := a.refreshDiagnosticLocked(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.currentDiagnosticLocked(s, time.Now()) == nil || polls != 1 {
		t.Fatal("health missing or unexpected poll")
	}
	if a.currentDiagnosticLocked(s, a.lastDiagnosticSuccess.Add(7*time.Second)) != nil {
		t.Fatal("stale observation published")
	}
	disconnected := s
	disconnected.Active = false
	if a.currentDiagnosticLocked(disconnected, time.Now()) != nil {
		t.Fatal("retired observation published")
	}
	blocked := s
	blocked.Readiness.Lifecycle = "cleanup_unconfirmed"
	if a.currentDiagnosticLocked(blocked, time.Now()) != nil {
		t.Fatal("blocked observation published")
	}
	src.err = errors.New("observation unavailable")
	if err := a.refreshDiagnosticLocked(context.Background()); err == nil {
		t.Fatal("failure not reported")
	}
	if a.currentDiagnosticLocked(s, time.Now()) != nil {
		t.Fatal("failed observation retained")
	}
}

func TestOnDemandDiagnosticsDoNotQueueBehindLifecycle(t *testing.T) {
	a := &appServer{}
	for _, export := range []bool{false, true} {
		a.lifecycleMu.Lock()
		done := make(chan error, 1)
		go func(export bool) {
			_, _, _, err := a.captureDiagnostic(context.Background(), export)
			done <- err
		}(export)
		select {
		case err := <-done:
			a.lifecycleMu.Unlock()
			if !errors.Is(err, errDiagnosticUnavailable) {
				t.Fatalf("busy diagnostic error: %v", err)
			}
		case <-time.After(time.Second):
			a.lifecycleMu.Unlock()
			<-done
			t.Fatal("advisory request queued behind lifecycle")
		}
	}
}

func TestDiagnosticFreshnessIncludesCollectionTime(t *testing.T) {
	o, err := sessiondiag.NewCollector(h.Config{Freshness: time.Minute, RequiredSuccesses: 2}, 32)
	if err != nil {
		t.Fatal(err)
	}
	var collecting time.Time
	a := &appServer{diagnostics: o, refreshDiagnostics: func(context.Context) error {
		collecting = time.Now()
		return nil
	}}
	before := time.Now()
	if err := a.refreshDiagnosticLocked(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.lastDiagnosticSuccess.Before(before) || a.lastDiagnosticSuccess.After(collecting) {
		t.Fatal("freshness timestamp excludes collection latency")
	}
	a.refreshDiagnostics = func(ctx context.Context) error { return errors.New("fixture error") }
	if err := a.refreshDiagnosticLocked(context.Background()); err == nil || !a.lastDiagnosticSuccess.IsZero() {
		t.Fatal("failed collection retained freshness")
	}
}

func TestDiagnosticExportRejectsAmbiguousConsentAndCancelledRequests(t *testing.T) {
	for _, tc := range []struct {
		name      string
		consent   []string
		cancelled bool
		want      int
	}{
		{"duplicate", []string{"export", "export"}, false, 403},
		{"conflicting", []string{"export", "no"}, false, 403},
		{"cancelled", []string{"export"}, true, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &appServer{origin: "http://127.0.0.1:12345", token: strings.Repeat("d", 64)}
			r := httptest.NewRequest("GET", a.origin+"/api/diagnostics/export", nil)
			r.Header.Set("Authorization", "Bearer "+a.token)
			for _, v := range tc.consent {
				r.Header.Add("X-Chimera-Diagnostic-Consent", v)
			}
			if tc.cancelled {
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			w := httptest.NewRecorder()
			a.authorized(a.diagnosticExport)(w, r)
			if w.Code != tc.want || !a.nextDiagnosticExport.IsZero() || a.diagnosticExportBusy {
				t.Fatal("invalid export reserved work", w.Code)
			}
		})
	}
}
