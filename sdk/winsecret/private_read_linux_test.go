// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package winsecret

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPrivateFileRegularBoundedSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profile")
	raw := []byte("fixture")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{int64(len(raw)), 100} {
		got, err := ReadPrivateFile(path, limit)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatal("private snapshot not returned", err)
		}
	}
	for _, limit := range []int64{0, -1, 1, math.MaxInt64} {
		if got, err := ReadPrivateFile(path, limit); err == nil || got != nil {
			t.Fatal("invalid or exceeded limit accepted", limit)
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadPrivateFile(path, 100); err == nil || got != nil {
		t.Fatal("nonprivate file accepted")
	}
}

func TestPrivateFileRejectsNonregularInput(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	// No producer is opened. Rejection must occur without reading or waiting
	// for a peer to supply data.
	for _, path := range []string{dir, fifo, filepath.Join(dir, "missing")} {
		if got, err := ReadPrivateFile(path, 100); err == nil || got != nil {
			t.Fatal("nonregular or unavailable input accepted")
		}
	}
}
