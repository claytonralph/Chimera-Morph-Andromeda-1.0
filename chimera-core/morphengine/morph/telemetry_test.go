// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestLegacySnapshotEpochAndReset(t *testing.T) {
	var c Controller
	if _, _, ok := c.Snapshot(); ok {
		t.Fatal("uninitialized controller marked ready")
	}
	now := time.Now()
	first := c.Next(now, 0)
	if p, epoch, ok := c.Snapshot(); !ok || p != first || epoch != 0 {
		t.Fatalf("initial snapshot %d %d %v", p, epoch, ok)
	}
	second := c.Next(now.Add(24*time.Second), 100)
	if p, epoch, ok := c.Snapshot(); !ok || p != second || epoch != 1 {
		t.Fatalf("after rotation: %d %d %v", p, epoch, ok)
	}
	c.Reset()
	if _, epoch, ok := c.Snapshot(); ok || epoch != 0 {
		t.Fatal("reset did not clear epoch")
	}
}

func TestGenomeSnapshotNeverExposesSeed(t *testing.T) {
	var c GenomeController
	if _, _, ok := c.Snapshot(); ok {
		t.Fatal("fresh genome marked ready")
	}
	now := time.Now()
	_, _, ready := c.Next(now)
	if !ready {
		t.Fatal("genome init failed")
	}
	if _, epoch, ok := c.Snapshot(); !ok || epoch != 0 {
		t.Fatal("epoch mismatch")
	}
	c.Next(now.Add(24 * time.Second))
	if _, epoch, ok := c.Snapshot(); !ok || epoch != 1 {
		t.Fatalf("epoch=%d", epoch)
	}
	c.Reset()
	if _, epoch, ok := c.Snapshot(); ok || epoch != 0 {
		t.Fatal("reset did not clear genome")
	}
}
