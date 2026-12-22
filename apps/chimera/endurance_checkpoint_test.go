// SPDX-License-Identifier: Apache-2.0

package main

import (
	"chimera.dev/contracts"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRC8012ConnectRefusesActiveRecording(t *testing.T) {
	m := &shutdownManager{}
	e := newEnduranceRecorder(m.Status, t.TempDir())
	if err := e.start(false); err != nil {
		t.Fatal(err)
	}
	defer e.stop()
	a := &appServer{manager: m, endurance: e}
	w := httptest.NewRecorder()
	a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"some config"}`)))
	if w.Code != http.StatusConflict || m.connects != 0 || !e.snapshot().Running {
		t.Fatalf("unexpected result %d, connects %d", w.Code, m.connects)
	}
}

func TestRC8012AbruptExitCheckpoint(t *testing.T) {
	const marker = "CHIMERA_TEST_CHECKPOINT_CHILD"
	if base := os.Getenv(marker); base != "" {
		e := newEnduranceRecorder(func() contracts.Status { return contracts.Status{Active: true} }, base)
		e.interval = 5 * time.Millisecond
		e.checkpointInterval = 10 * time.Millisecond
		e.probe = func(context.Context) (string, int64) { return "ok", 14 }
		if err := e.start(true); err != nil {
			os.Exit(24)
		}
		until := time.Now().Add(4 * time.Second)
		for e.snapshot().LastCheckpoint.IsZero() && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
		}
		if e.snapshot().LastCheckpoint.IsZero() {
			os.Exit(25)
		}
		os.Exit(23) // intentionally skip all recorder cleanup
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRC8012AbruptExitCheckpoint$")
	c.Env = append(os.Environ(), marker+"="+dir)
	err := c.Run()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 23 {
		t.Fatalf("unexpected child exit: %v", err)
	}
	dirs, err := os.ReadDir(dir)
	if err != nil || len(dirs) != 1 {
		t.Fatalf("session directory: %v", err)
	}
	s := readCheckpointSummary(t, filepath.Join(dir, dirs[0].Name(), "chimera-endurance.zip"))
	if !s.Running || s.Reason != "recording_checkpoint" || s.Success < 1 || s.LatencyP95MS != 14 || s.Directory != "" {
		t.Fatalf("bad recovered report: %+v", s)
	}
}
