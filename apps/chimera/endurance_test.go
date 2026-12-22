// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"chimera.dev/awgadapter"
)

func TestEnduranceRecorder(t *testing.T) {
	e := newEnduranceRecorder(func() awgadapter.Status {
		return awgadapter.Status{Active: true, Connected: true, ConnectionState: "authenticated", RxBytes: 42, LastError: "SECRET NEVER EXPORT"}
	}, t.TempDir())
	e.interval = 5 * time.Millisecond
	e.duration = 60 * time.Millisecond
	e.probe = func(context.Context) (string, int64) { return "ok", 3 }
	if err := e.start(true); err != nil {
		t.Fatal(err)
	}
	if err := e.start(true); err == nil {
		t.Fatal("duplicate start")
	}
	select {
	case <-e.done:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}
	s := e.snapshot()
	if s.Running || s.Samples < 1 || s.Success != s.Samples || s.Reason != "duration_complete" {
		t.Fatalf("%+v", s)
	}
	b, err := e.archive()
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(z.File) != 3 { // samples, summary, analysis
		t.Fatal(err)
	}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil || strings.Contains(string(data), "SECRET NEVER EXPORT") {
			t.Fatal("secret or read error")
		}
		if f.Name == "summary.json" {
			var s2 enduranceSummary
			if json.Unmarshal(data, &s2) != nil || s2.Samples != s.Samples || s2.Directory != "" {
				t.Fatal("invalid summary")
			}
		}
	}
	if _, err := os.Stat(filepath.Join(s.Directory, "chimera-endurance.zip")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.Directory, "summary.json")); err != nil {
		t.Fatal(err)
	}
	if err := e.start(false); err != nil {
		t.Fatal(err)
	}
	e.stop()
	if e.snapshot().Running {
		t.Fatal("stop failed")
	}
}
func TestEnduranceStopAndLiveExport(t *testing.T) {
	e := newEnduranceRecorder(func() awgadapter.Status { return awgadapter.Status{Active: true} }, t.TempDir())
	e.interval = 10 * time.Millisecond
	e.probe = func(context.Context) (string, int64) { return "read_failed", 10 }
	if err := e.start(true); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for e.snapshot().Samples == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if _, err := e.archive(); err != nil {
		t.Fatal(err)
	}
	e.stop()
	if e.snapshot().Failed == 0 {
		t.Fatal("failure not recorded")
	}
}

func TestNetworkFingerprintOrderAndPrivacy(t *testing.T) {
	a := fingerprintRows([]byte("session-one"), []string{"eth0|192.0.2.1", "wifi|2001:db8::1"})
	if len(a) != 64 || a != fingerprintRows([]byte("session-one"), []string{"wifi|2001:db8::1", "eth0|192.0.2.1"}) || a == fingerprintRows([]byte("session-two"), []string{"eth0|192.0.2.1", "wifi|2001:db8::1"}) || a == fingerprintRows([]byte("session-one"), []string{"eth0|192.0.2.2", "wifi|2001:db8::1"}) {
		t.Fatal("fingerprint stability or separation failed")
	}
}
func TestEnduranceObservedRecoveryAndNetworkChange(t *testing.T) {
	e := newEnduranceRecorder(func() awgadapter.Status { return awgadapter.Status{Active: true} }, t.TempDir())
	e.interval = 8 * time.Millisecond
	e.duration = time.Second
	n := 0
	e.network = func([]byte) (string, bool) {
		if n < 2 {
			return "first", true
		}
		return "second", true
	}
	e.probe = func(context.Context) (string, int64) {
		n++
		if n <= 2 {
			return "read_failed", 1
		}
		return "ok", 1
	}
	if err := e.start(true); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for e.snapshot().Success == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	e.stop()
	s := e.snapshot()
	if s.Outages != 1 || s.Recoveries != 1 || s.NetworkChanges != 1 || s.LongestGapMS <= 0 || s.Failed != 2 {
		t.Fatalf("%+v", s)
	}
}
func TestEnduranceDeadlineCancelsProbe(t *testing.T) {
	e := newEnduranceRecorder(func() awgadapter.Status { return awgadapter.Status{Active: true} }, t.TempDir())
	e.duration = 25 * time.Millisecond
	e.probe = func(ctx context.Context) (string, int64) { <-ctx.Done(); return "cancelled", 0 }
	if err := e.start(true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.done:
	case <-time.After(time.Second):
		t.Fatal("deadline did not cancel probe")
	}
	if s := e.snapshot(); s.Reason != "duration_complete" || s.Running {
		t.Fatalf("%+v", s)
	}
}

func TestRC8012LatencyDistribution(t *testing.T) {
	e := newEnduranceRecorder(nil, t.TempDir())
	e.latencies = []int64{12, 1, 100, 2, 4, 3, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19}
	s := e.snapshot()
	if s.LatencyCount != 20 || s.LatencyMinMS != 1 || s.LatencyMaxMS != 100 || s.LatencyP50MS != 10 || s.LatencyP95MS != 19 || s.LatencyMeanMS != 14.5 {
		t.Fatalf("unexpected distribution: %+v", s)
	}
	if e.latencies[0] != 12 {
		t.Fatal("snapshot mutated original order")
	}
}

func readCheckpointSummary(t *testing.T, path string) enduranceSummary {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range z.File {
		if f.Name == "summary.json" {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			var s enduranceSummary
			if err = json.NewDecoder(r).Decode(&s); err != nil {
				t.Fatal(err)
			}
			return s
		}
	}
	t.Fatal("summary missing")
	return enduranceSummary{}
}
func TestRC8012CheckpointAndFinalReplacement(t *testing.T) {
	e := newEnduranceRecorder(func() awgadapter.Status { return awgadapter.Status{Active: true} }, t.TempDir())
	e.interval = 5 * time.Millisecond
	e.duration = 3 * time.Second
	e.checkpointInterval = 10 * time.Millisecond
	e.probe = func(context.Context) (string, int64) { return "ok", 42 }
	if err := e.start(true); err != nil {
		t.Fatal(err)
	}
	defer e.stop()
	deadline := time.Now().Add(time.Second)
	for e.snapshot().LastCheckpoint.IsZero() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	path := filepath.Join(e.snapshot().Directory, "chimera-endurance.zip")
	c := readCheckpointSummary(t, path)
	if !c.Running || c.Reason != "recording_checkpoint" || c.Success < 1 || c.LatencyCount != c.Success || c.LatencyP95MS != 42 || c.Directory != "" {
		t.Fatalf("bad checkpoint: %+v", c)
	}
	first := c.LastCheckpoint
	for !e.snapshot().LastCheckpoint.After(first) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !e.snapshot().LastCheckpoint.After(first) {
		t.Fatal("no replacement checkpoint")
	}
	e.stop()
	c = readCheckpointSummary(t, path)
	if c.Running || c.Reason != "stopped" || c.Success != e.snapshot().Success || c.LastCheckpoint.IsZero() {
		t.Fatalf("bad final: %+v", c)
	}
	if err := e.start(false); err != nil {
		t.Fatal(err)
	}
	e.stop()
	if s := e.snapshot(); s.LatencyCount != 0 {
		t.Fatal("previous latency samples carried over")
	}
}
func TestRC8012AtomicReportFailureKeepsDestination(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "destination")
	if err := os.Mkdir(dst, 0700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(dst, "keep")
	if err := os.WriteFile(sentinel, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := atomicReportWrite(dst, []byte("new")); err == nil {
		t.Fatal("unexpected rename success")
	}
	b, err := os.ReadFile(sentinel)
	if err != nil || string(b) != "old" {
		t.Fatal("previous destination lost")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary file leaked")
	}
}

func TestEnduranceTargetFollowsProfile(t *testing.T) {
	for profile, want := range map[string]string{
		"[Interface]\nPQControl = 10.9.0.1:51831\nDNS = 10.9.0.1\n": "10.9.0.1",
		"[Interface]\nDNS = 10.20.0.1, 1.1.1.1\n":                   "10.20.0.1",
		"[Interface]\nDNS = 1.1.1.1\n":                              "10.203.71.1",
	} {
		if got := enduranceTargetFor(profile).String(); got != want {
			t.Fatalf("%q: got %s want %s", profile, got, want)
		}
	}
}
