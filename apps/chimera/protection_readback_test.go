// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"chimera.dev/contracts"
)

type protectionFixture struct {
	state                 contracts.Status
	active                bool
	connects, disconnects int
	cleanupErr            error
}

func (f *protectionFixture) ConnectContext(context.Context, string, string) error {
	f.connects++
	f.active = true
	return nil
}
func (f *protectionFixture) Disconnect() error {
	f.disconnects++
	if f.cleanupErr == nil {
		f.active = false
	}
	return f.cleanupErr
}
func (f *protectionFixture) Status() contracts.Status {
	if f.active {
		return f.state
	}
	return contracts.Status{ConnectionState: "disconnected"}
}
func liveProtection() contracts.Status {
	return contracts.Status{Active: true, RuntimeEvidenceAvailable: true, ConnectionState: "awaiting_handshake", FullTunnel: true, KillSwitch: true, VPNDNSConfigured: true, Carrier: contracts.CarrierStatus{Running: true, Mode: "direct"}}
}
func TestExplicitProtectionStartupReadback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("existing Linux desktop full-tunnel request scope")
	}
	for _, tc := range []struct {
		name       string
		alter      func(*contracts.Status)
		cleanupErr error
		want       int
	}{
		{"valid pending handshake", func(*contracts.Status) {}, nil, 200},
		{"no full tunnel", func(s *contracts.Status) { s.FullTunnel = false }, nil, 409},
		{"no firewall", func(s *contracts.Status) { s.KillSwitch = false }, nil, 409},
		{"no DNS", func(s *contracts.Status) { s.VPNDNSConfigured = false }, nil, 409},
		{"no fresh readback", func(s *contracts.Status) { s.RuntimeEvidenceAvailable = false }, nil, 409},
		{"stopped backend", func(s *contracts.Status) { s.ConnectionState = "backend_stopped" }, nil, 409},
		{"rollback failure", func(s *contracts.Status) { s.VPNDNSConfigured = false }, errors.New("cleanup fixture failure"), 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &protectionFixture{state: liveProtection(), cleanupErr: tc.cleanupErr}
			tc.alter(&f.state)
			a := &appServer{manager: f}
			profile := protectionProfile("DNS = 10.8.0.1", "0.0.0.0/0")
			// Use the actual HTTP request parsing and profile requirement gate.
			quoted, err := json.Marshal(profile)
			if err != nil {
				t.Fatal(err)
			}
			body := `{"config":` + string(quoted) + `,"require_full_tunnel":true,"require_netguard":true,"require_dns_protection":true}`
			w := httptest.NewRecorder()
			a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(body)))
			if w.Code != tc.want || f.connects != 1 {
				t.Fatalf("status %d connects %d: %s", w.Code, f.connects, w.Body.String())
			}
			if tc.want == 200 {
				if f.disconnects != 0 || !f.active {
					t.Fatal("valid owner retired")
				}
				return
			}
			if f.disconnects != 1 || a.directCleanupFailed != (tc.cleanupErr != nil) || f.active != (tc.cleanupErr != nil) {
				t.Fatal("owner cleanup result not retained")
			}
			if tc.cleanupErr != nil {
				w = httptest.NewRecorder()
				a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(body)))
				if w.Code == 200 || f.connects != 1 {
					t.Fatal("replacement admitted after uncertain cleanup")
				}
			}
		})
	}
}

func TestDNSReadinessRequiresExplicitConfiguration(t *testing.T) {
	base := liveProtection()
	for _, tc := range []struct {
		name       string
		alter      func(*contracts.Status)
		want       string
		configured bool
	}{
		{"configured", func(*contracts.Status) {}, "vpn", true},
		{"no DNS", func(s *contracts.Status) { s.VPNDNSConfigured = false }, "not_configured", false},
		{"split", func(s *contracts.Status) { s.FullTunnel = false }, "not_attested", false},
		{"guard lost", func(s *contracts.Status) { s.KillSwitch = false }, "not_attested", false},
		{"stale", func(s *contracts.Status) { s.RuntimeEvidenceAvailable = false }, "not_attested", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			tc.alter(&s)
			out := describeApplicationStatus(s, false, false)
			if out.Readiness.DNS != tc.want || out.VPNDNSConfigured != tc.configured {
				t.Fatalf("unexpected DNS state: %+v", out)
			}
		})
	}
}
