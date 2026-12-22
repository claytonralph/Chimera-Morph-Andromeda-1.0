// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"context"
	"testing"

	"chimera.dev/chimeraapp/internal/processresources"
)

func TestDesktopProcessResourcesIndependentOfConnection(t *testing.T) {
	o, err := processresources.NewObserver()
	if err != nil {
		t.Fatal(err)
	}
	m := &shutdownManager{}
	a := &appServer{manager: m, processResources: o}
	a.pollDiagnostic(context.Background())
	s := a.statusLocked()
	if s.ProcessResources == nil || s.ProcessResources.Stale || s.ProcessResources.HeapBytes.Value == nil || s.Active || s.Connected {
		t.Fatal("local resource diagnostics not independent of connection")
	}
	if m.connects != 0 || m.disconnects != 0 {
		t.Fatal("resource observation attempted actuation")
	}
	a.closing = true
	if a.statusLocked().ProcessResources != nil {
		t.Fatal("closing host published current resource diagnostics")
	}
}
