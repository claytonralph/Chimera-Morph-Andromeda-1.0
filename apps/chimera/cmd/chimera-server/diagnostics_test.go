//go:build linux

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	d "chimera.dev/controller/telemetry/diagnostics"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type invalidBundle struct{}

func (invalidBundle) WriteBundle(w io.Writer) error { _, e := w.Write([]byte("invalid")); return e }
func TestServerDiagnosticExportIsCanonicalAndExclusive(t *testing.T) {
	j, e := d.New(32)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.Begin(1, time.Now()); e != nil {
		t.Fatal(e)
	}
	if e = j.End(1, time.Now()); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "diagnostics.zip")
	if e = writeDiagnosticBundle(path, invalidBundle{}); e == nil {
		t.Fatal("invalid accepted")
	}
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("invalid export created a file")
	}
	if e = writeDiagnosticBundle(path, j); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	safe, e := d.ValidateAndRepackBundle(raw)
	if e != nil || !bytes.Equal(safe, raw) {
		t.Fatal(e)
	}
	st, e := os.Stat(path)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	if e = writeDiagnosticBundle(path, j); e == nil {
		t.Fatal("overwrote existing file")
	}
	link := path + ".link"
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if e = writeDiagnosticBundle(link, j); e == nil {
		t.Fatal("followed symlink")
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(raw, after) {
		t.Fatal("original changed", e)
	}
}
