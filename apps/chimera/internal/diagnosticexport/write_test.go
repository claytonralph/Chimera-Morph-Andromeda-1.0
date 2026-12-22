// SPDX-License-Identifier: Apache-2.0

package diagnosticexport

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"chimera.dev/controller/telemetry/diagnostics"
)

type failingCollector struct{}

func (failingCollector) WriteBundle(io.Writer) error { return errors.New("collector failed") }

type rawCollector []byte

func (r rawCollector) WriteBundle(w io.Writer) error { _, err := w.Write(r); return err }

func journal(t *testing.T) *diagnostics.Journal {
	t.Helper()
	j, err := diagnostics.New(8)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Begin(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	return j
}

func TestWritePublishesValidatedBundle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "chimera-diagnostics.json")
	if err := Write(path, journal(t)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		t.Fatalf("bundle not published: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("bundle mode %v, want 0600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("staging file left behind: %v %v", entries, err)
	}
}

func TestWriteRefusesExistingDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.json")
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, journal(t)); err == nil {
		t.Fatal("existing file replaced")
	}
	if b, _ := os.ReadFile(path); string(b) != "keep" {
		t.Fatal("existing file changed")
	}
}

func TestWriteRefusesBadInput(t *testing.T) {
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		path string
		c    interface{ WriteBundle(io.Writer) error }
	}{
		"nil collector":    {filepath.Join(dir, "a.json"), nil},
		"empty path":       {"", journal(t)},
		"collector error":  {filepath.Join(dir, "b.json"), failingCollector{}},
		"invalid bundle":   {filepath.Join(dir, "c.json"), rawCollector(`{"not":"a bundle"}`)},
		"missing parent":   {filepath.Join(dir, "missing", "d.json"), journal(t)},
		"directory target": {dir + string(os.PathSeparator) + "..", journal(t)},
	} {
		if err := Write(tc.path, tc.c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("refused writes left files: %v", entries)
	}
}

func TestWriteConcurrentNoReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.json")
	collectors := []interface{ WriteBundle(io.Writer) error }{journal(t), journal(t)}
	start := make(chan struct{})
	done := make(chan error, len(collectors))
	for _, collector := range collectors {
		go func(c interface{ WriteBundle(io.Writer) error }) {
			<-start
			done <- Write(path, c)
		}(collector)
	}
	close(start)
	successes := 0
	for range collectors {
		if err := <-done; err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent publication successes: %d, want 1", successes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := diagnostics.ValidateAndRepackBundle(data); err != nil {
		t.Fatal("published invalid bundle", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected files: %v %v", entries, err)
	}
}
