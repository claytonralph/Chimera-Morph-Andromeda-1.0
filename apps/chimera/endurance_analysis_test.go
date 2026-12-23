// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"chimera.dev/contracts"
	"chimera.dev/enduranceanalysis"
)

// Exercise the actual recorder and export format. Probe outcomes are injected;
// this is a compatibility regression, not evidence of protected network uptime.
func TestP09ActualRecorderExport(t *testing.T) {
	e := newEnduranceRecorder(func() contracts.Status {
		return contracts.Status{Active: true, Connected: true, RxBytes: 42, ConnectionState: "authenticated"}
	}, t.TempDir())
	e.interval = 10 * time.Millisecond
	e.duration = 100 * time.Millisecond
	e.probe = func(context.Context) (string, int64) { return "ok", 3 }
	if err := e.start(true); err != nil {
		t.Fatal(err)
	}
	defer e.stop()
	select {
	case <-e.done:
	case <-time.After(5 * time.Second):
		t.Fatal("recorder timeout")
	}
	data, err := e.archive()
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	summary := e.snapshot()
	for _, f := range z.File {
		if f.Name != "samples.jsonl" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		report, err := enduranceanalysis.Analyse(r, enduranceanalysis.Policy{MinSamples: 1, MaxGapMS: 5000, MaxLatencyP95MS: 3})
		if err != nil || !report.SampleCriteriaMet || report.Samples != summary.Samples || report.Success != summary.Success || report.LatencyP95MS != summary.LatencyP95MS {
			t.Fatalf("report=%+v summary=%+v error=%v", report, summary, err)
		}
		return
	}
	t.Fatal("missing samples.jsonl")
}

// The export carries the analyser's verdict on the recording.
func TestEnduranceExportIncludesAnalysis(t *testing.T) {
	e := newEnduranceRecorder(func() contracts.Status {
		return contracts.Status{Active: true, Connected: true, ConnectionState: "authenticated"}
	}, t.TempDir())
	e.interval = 10 * time.Millisecond
	e.duration = 600 * time.Millisecond // Windows timers can take 45 ms per tick
	e.probe = func(context.Context) (string, int64) { return "ok", 4 }
	if err := e.start(true); err != nil {
		t.Fatal(err)
	}
	defer e.stop()
	select {
	case <-e.done:
	case <-time.After(5 * time.Second):
		t.Fatal("recorder timeout")
	}
	data, err := e.archive()
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var report enduranceanalysis.Report
	found := false
	for _, f := range zr.File {
		if f.Name != "analysis.json" {
			continue
		}
		r, _ := f.Open()
		if err := json.NewDecoder(r).Decode(&report); err != nil {
			t.Fatal(err)
		}
		found = true
	}
	if !found || report.Samples < 5 || report.Failed != 0 || report.LatencyMaxMS != 4 {
		t.Fatalf("analysis missing or wrong: found=%v %+v", found, report)
	}
}
