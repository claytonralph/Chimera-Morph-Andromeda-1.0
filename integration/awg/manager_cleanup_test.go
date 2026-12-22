// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	"strings"
	"testing"
)

func TestCleanupFailureBlocksReconnectAndRepeatedDisconnect(t *testing.T) {
	m := NewManager(nil)
	cause := errors.New("route removal failed")
	m.mu.Lock()
	err := m.recordCleanupFailure(cause)
	m.mu.Unlock()
	if !errors.Is(err, cause) {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := m.Disconnect(); !errors.Is(err, cause) {
			t.Fatalf("disconnect %d: %v", i, err)
		}
		if err := m.Connect("invalid config", ""); !errors.Is(err, cause) {
			t.Fatalf("connect %d: %v", i, err)
		}
		s := m.Status()
		if s.Active || s.Connected || s.ConnectionState != "cleanup_failed" || !strings.Contains(s.LastError, cause.Error()) {
			t.Fatalf("unsafe status: %+v", s)
		}
	}
}

func TestCleanInactiveManagerDisconnectIsIdempotent(t *testing.T) {
	m := NewManager(nil)
	for i := 0; i < 2; i++ {
		if err := m.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if s := m.Status(); s.Active || s.Connected || s.ConnectionState != "disconnected" {
			t.Fatalf("unexpected status: %+v", s)
		}
	}
}

func TestManagerCarrierAdmissionPreservesStagingBoundary(t *testing.T) {
	for _, mode := range []string{"", "direct", "quic", "http3", "tls"} {
		if err := validateManagerCarrierAdmission(CarrierConfig{Mode: mode}); err != nil {
			t.Fatal("existing carrier admission unexpectedly changed", mode, err)
		}
	}
	for _, role := range []string{"client", "server"} {
		if err := validateManagerCarrierAdmission(CarrierConfig{Mode: "tls", Role: role}); err != nil {
			t.Fatal("TCP/TLS carrier must be admitted by the application manager", role, err)
		}
	}
}
