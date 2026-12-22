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
// and atomic no-replace link prevent exposing a partial destination. The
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
	if slot == "." || slot == ".." || slot == string(os.PathSeparator) {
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
	n, writeErr := f.Write(safe)
	if n != len(safe) && writeErr == nil {
		writeErr = io.ErrShortWrite
	}
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return errors.New("diagnostic staging failed")
	}
	if err := root.Link(stage, slot); err != nil {
		return errors.New("diagnostic publication refused")
	}
	if err := root.Remove(stage); err != nil {
		return errors.New("diagnostic published; staging cleanup uncertain")
	}
	if err := d.Sync(); err != nil {
		return errors.New("diagnostic publication durability uncertain")
	}
	readback, err := root.ReadFile(slot)
	if err != nil || !bytes.Equal(readback, safe) {
		return errors.New("diagnostic publication readback uncertain")
	}
	return nil
}
