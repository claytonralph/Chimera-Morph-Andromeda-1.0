// SPDX-License-Identifier: Apache-2.0

package main

import (
	"chimera.dev/contracts"
	h "chimera.dev/controller/telemetry/connectionhealth"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestApplicationReadinessUsesCurrentEvidence(t *testing.T) {
	s := contracts.Status{Active: true, Connected: true, ConnectionState: "connected", RuntimeEvidenceAvailable: true, ReceiveRecoveryState: "ready", Carrier: contracts.CarrierStatus{Mode: "direct", Running: true}, Runtime: contracts.RuntimeEvidence{MobilityObservationEnabled: true, BioCoreObservationEnabled: true}}
	got := describeApplicationStatus(s, false, true)
	r := got.Readiness
	if r.Routing != "split_tunnel_only" || r.Netguard != "not_attested" || r.DNS != "not_attested" || r.ContinuousPQ != "unavailable" || r.Dataplane != "local_counters" || r.Mobility != "observation_only" || r.BioCore != "local_observation" || r.Recovery != "ready" || r.Diagnostics != "connected_advisory" {
		t.Fatalf("unexpected readiness: %+v", r)
	}
	for _, state := range []string{"cleanup_failed", "backend_stopped", "carrier_stopped", "status_unavailable", "disconnected"} {
		s.ConnectionState = state
		got = describeApplicationStatus(s, false, true)
		if got.RuntimeEvidenceAvailable || got.Readiness.Dataplane != "unavailable" || got.Readiness.Routing != "split_tunnel_only" {
			t.Fatalf("stale evidence: %s %+v", state, got.Readiness)
		}
	}
	s.ConnectionState = "connected"
	got = describeApplicationStatus(s, true, true)
	if got.Connected || got.RuntimeEvidenceAvailable {
		t.Fatal("terminal lifecycle represented as live")
	}
}

func TestRequiredNetworkProtectionCannotSilentlyDowngrade(t *testing.T) {
	for _, flag := range []string{"require_full_tunnel", "require_netguard", "require_dns_protection", "require_continuous_pq"} {
		m := &shutdownManager{}
		a := &appServer{manager: m}
		w := httptest.NewRecorder()
		a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"fixture","`+flag+`":true}`)))
		// A requirement the profile cannot satisfy is refused before admission.
		if w.Code != http.StatusBadRequest || m.connects != 0 {
			t.Fatalf("%s: %d / %d", flag, w.Code, m.connects)
		}
	}
	for _, body := range []string{`{"config":"fixture","unknown_requirement":true}`, `{"config":"fixture"}{"require_full_tunnel":true}`} {
		m := &shutdownManager{}
		a := &appServer{manager: m}
		w := httptest.NewRecorder()
		a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest || m.connects != 0 {
			t.Fatalf("invalid request accepted: %d", w.Code)
		}
	}
}

func TestApplicationDiagnosticProjection(t *testing.T) {
	base := contracts.Status{Active: true, Connected: true, ConnectionState: "authenticated", RuntimeEvidenceAvailable: true, Carrier: contracts.CarrierStatus{Running: true}}
	for _, tc := range []struct {
		name                     string
		wired, closing, observed bool
		want                     string
	}{
		{"unwired", false, false, true, "unavailable"},
		{"wired without observation", true, false, false, "not_current"},
		{"current observation", true, false, true, "current_advisory"},
		{"closing", true, true, true, "not_current"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := describeApplicationStatus(base, tc.closing, tc.wired)
			var sample *h.Snapshot
			if tc.observed {
				sample = &h.Snapshot{}
			}
			s.attachDiagnostic(sample)
			if s.Readiness.DiagnosticObservation != tc.want || (s.Health != nil) != (tc.want == "current_advisory") {
				t.Fatalf("unexpected diagnostic projection: %+v", s.Readiness)
			}
			s.attachDiagnostic(nil)
			if s.Health != nil || s.Readiness.DiagnosticObservation == "current_advisory" {
				t.Fatal("old sample retained")
			}
		})
	}
}

func TestApplicationStatusDoesNotReportInactiveCarrierConnected(t *testing.T) {
	base := contracts.Status{Active: true, Connected: true, ConnectionState: "authenticated", RuntimeEvidenceAvailable: true, Carrier: contracts.CarrierStatus{Running: true}}
	for _, tc := range []struct {
		name   string
		mutate func(*contracts.Status)
	}{
		{"inactive", func(s *contracts.Status) { s.Active = false }},
		{"carrier stopped", func(s *contracts.Status) { s.Carrier.Running = false }},
		{"unexpected stop", func(s *contracts.Status) { s.Carrier.StoppedUnexpectedly = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			tc.mutate(&s)
			out := describeApplicationStatus(s, false, true)
			if out.Connected || out.RuntimeEvidenceAvailable {
				t.Fatal("inactive session reported as connected")
			}
		})
	}
}

func TestApplicationStatusRejectsStalePositiveConnectionState(t *testing.T) {
	for _, state := range []string{"connected", "authenticated"} {
		t.Run(state, func(t *testing.T) {
			s := contracts.Status{Active: true, Connected: true, ConnectionState: state, RuntimeEvidenceAvailable: false, Carrier: contracts.CarrierStatus{Running: true}}
			got := describeApplicationStatus(s, false, true)
			if got.Connected || got.RuntimeEvidenceAvailable || got.ConnectionState != "status_unavailable" || !got.Active {
				t.Fatalf("stale positive state projected as current: %+v", got.Status)
			}
			s.RuntimeEvidenceAvailable = true
			got = describeApplicationStatus(s, false, true)
			if !got.Connected || !got.RuntimeEvidenceAvailable || got.ConnectionState != state {
				t.Fatalf("current positive state lost: %+v", got.Status)
			}
		})
	}
}

func TestProtectionClaimsRequireCurrentEvidence(t *testing.T) {
	base := contracts.Status{Active: true, Connected: true, ConnectionState: "authenticated", RuntimeEvidenceAvailable: true, FullTunnel: true, KillSwitch: true, ContinuousPQ: "active", PQRenewedAt: "2030-01-01T00:00:00Z", Carrier: contracts.CarrierStatus{Running: true}}
	for _, tc := range []struct {
		name    string
		mutate  func(*contracts.Status)
		closing bool
	}{
		{name: "missing evidence", mutate: func(s *contracts.Status) { s.RuntimeEvidenceAvailable = false }},
		{name: "backend stopped", mutate: func(s *contracts.Status) { s.ConnectionState = "backend_stopped" }},
		{name: "cleanup failed", mutate: func(s *contracts.Status) { s.ConnectionState = "cleanup_failed" }},
		{name: "closing", closing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			if tc.mutate != nil {
				tc.mutate(&s)
			}
			out := describeApplicationStatus(s, tc.closing, false)
			if out.Connected || out.KillSwitch || out.ContinuousPQ != "" || out.PQRenewedAt != "" || out.Readiness.Netguard == "kill_switch_active" || out.Readiness.ContinuousPQ == "active" {
				t.Fatalf("stale protection claim: %+v", out)
			}
			if !out.FullTunnel || !out.Active {
				t.Fatal("resource ownership information lost")
			}
		})
	}
	out := describeApplicationStatus(base, false, false)
	if !out.Connected || !out.KillSwitch || out.ContinuousPQ != "active" || out.PQRenewedAt != base.PQRenewedAt {
		t.Fatalf("current evidence lost: %+v", out)
	}
}

func TestApplicationStatusSanitisesStatusHint(t *testing.T) {
	s := contracts.Status{StatusHint: "private_key=fixture-secret"}
	out := describeApplicationStatus(s, false, false)
	if strings.Contains(out.StatusHint, "fixture-secret") {
		t.Fatal("credential in status hint")
	}
	s.StatusHint = "check connection\nsettings"
	out = describeApplicationStatus(s, false, false)
	if strings.Contains(out.StatusHint, "\n") {
		t.Fatal("control character in status hint")
	}
}

func TestSplitTunnelCannotClaimFullTunnelProtection(t *testing.T) {
	s := contracts.Status{Active: true, Connected: true, ConnectionState: "authenticated", RuntimeEvidenceAvailable: true, KillSwitch: true, VPNDNSConfigured: true, Carrier: contracts.CarrierStatus{Running: true}}
	got := describeApplicationStatus(s, false, false)
	if got.KillSwitch || got.VPNDNSConfigured || got.Readiness.Netguard != "not_attested" || got.Readiness.DNS != "not_attested" {
		t.Fatal("contradictory split-tunnel protection reported")
	}
	if !got.Connected || !got.RuntimeEvidenceAvailable {
		t.Fatal("valid local session evidence lost")
	}
}
