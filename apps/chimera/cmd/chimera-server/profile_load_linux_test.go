// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package main

import (
	"path/filepath"
	"syscall"
	"testing"
)

// Exercise the actual server profile entry point without opening a native
// tunnel or starting a service. The existing CI selection includes this test.
func TestServerProfileRejectsNonregularInput(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "server-profile")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if profile, _, err := loadValidatedServerProfile(fifo); err == nil || profile != "" {
		t.Fatal("nonregular server configuration admitted")
	}
}
