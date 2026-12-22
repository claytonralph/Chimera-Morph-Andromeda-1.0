// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"chimera.dev/contracts"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type finalReadbackManager struct {
	shutdownManager
	onStatus func()
}

func (m *finalReadbackManager) Status() contracts.Status {
	if m.onStatus != nil {
		m.onStatus()
	}
	return contracts.Status{}
}
func TestFinalReadbackCancellationRetiresSession(t *testing.T) {
	for _, fail := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		m := &finalReadbackManager{onStatus: cancel}
		if fail {
			m.err = errors.New("cleanup fixture failure")
		}
		a := &appServer{manager: m}
		result := a.startConnection(ctx, connectionRequest{Config: "fixture", Interface: "tun"})
		cancel()
		want := http.StatusRequestTimeout
		if fail {
			want = http.StatusInternalServerError
		}
		if result.code != want || m.connects != 1 || m.disconnects != 1 || a.directCleanupFailed != fail {
			t.Fatalf("cancelled final readback: result=%+v connects=%d disconnects=%d cleanupFailed=%v", result, m.connects, m.disconnects, a.directCleanupFailed)
		}
	}
}
func TestDisconnectAfterShutdownDoesNotReenterOwner(t *testing.T) {
	m := &shutdownManager{}
	a := &appServer{manager: m}
	if started, err := a.beginShutdown(); !started || err != nil {
		t.Fatal(started, err)
	}
	m.err = errors.New("retired owner must not be used")
	result := a.stopConnection()
	if result.code != http.StatusConflict || m.disconnects != 1 || a.directCleanupFailed {
		t.Fatalf("retired owner called again: result=%+v disconnects=%d", result, m.disconnects)
	}
}
func TestDNSStatusNoteUsesLocalDisplayBoundary(t *testing.T) {
	for _, note := range []string{"private_key=fixture-secret", "DNS\nsecond line"} {
		out := describeApplicationStatus(contracts.Status{DNSNote: note}, false, false)
		if strings.Contains(out.DNSNote, "fixture-secret") || strings.Contains(out.DNSNote, "\n") {
			t.Fatalf("unsanitized note: %q", out.DNSNote)
		}
	}
}
