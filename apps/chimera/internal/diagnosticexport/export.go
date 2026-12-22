// SPDX-License-Identifier: Apache-2.0

// Package diagnosticexport publishes only validated, redacted diagnostic
// bundles. It has no networking or lifecycle authority.
package diagnosticexport

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"chimera.dev/controller/telemetry/diagnostics"
)

// Write validates the complete bundle before staging it. A pinned directory
// and atomic no-replace publication prevent exposing a partial destination. The
// caller must select a trusted local parent directory.
func Write(path string, collector interface{ WriteBundle(io.Writer) error }) error {
	if collector == nil || path == "" {
		return errors.New("diagnostic export unavailable")
	}
	var raw bytes.Buffer
	if err := collector.WriteBundle(&raw); err != nil {
		return errors.New("diagnostic collection unavailable")
	}
	safe, err := diagnostics.ValidateAndRepackBundle(raw.Bytes())
	if err != nil {
		return errors.New("diagnostic bundle validation failed")
	}
	dir, slot := filepath.Dir(path), filepath.Base(path)
	if slot == "." || slot == ".." || slot == string(os.PathSeparator) || !validSlot(slot) {
		return errors.New("invalid diagnostic destination")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("diagnostic directory unavailable")
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return errors.New("diagnostic directory unavailable")
	}
	defer d.Close()
	if _, err := root.Lstat(slot); !errors.Is(err, os.ErrNotExist) {
		return errors.New("diagnostic destination already exists or is unavailable")
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return errors.New("diagnostic staging unavailable")
	}
	stage := ".chimera-diagnostic-" + hex.EncodeToString(token[:])
	f, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("diagnostic staging unavailable")
	}
	defer root.Remove(stage)
	staged, statErr := f.Stat()
	if statErr != nil || !staged.Mode().IsRegular() {
		_ = f.Close()
		return errors.New("diagnostic staging unavailable")
	}
	n, writeErr := f.Write(safe)
	if n != len(safe) && writeErr == nil {
		writeErr = io.ErrShortWrite
	}
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return errors.New("diagnostic staging failed")
	}
	if err := publish(root, d, stage, slot); err != nil {
		return err
	}
	// Check the identity, bytes, and platform-specific durability of the
	// exact published object, rather than trusting a second path lookup.
	// Use a bounded read to prevent unexpected file growth during readback.
	published, err := root.OpenFile(slot, publishedReadFlags, 0)
	if err != nil {
		return errors.New("diagnostic publication readback uncertain")
	}
	defer published.Close()
	info, err := published.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(staged, info) || info.Size() != int64(len(safe)) {
		return errors.New("diagnostic publication identity uncertain")
	}
	if err := syncPublished(published); err != nil {
		return errors.New("diagnostic publication durability uncertain")
	}
	readback, err := io.ReadAll(io.LimitReader(published, int64(len(safe))+1))
	if err != nil || !bytes.Equal(readback, safe) {
		return errors.New("diagnostic publication readback uncertain")
	}
	if err := published.Close(); err != nil {
		return errors.New("diagnostic publication close uncertain")
	}
	return nil
}
