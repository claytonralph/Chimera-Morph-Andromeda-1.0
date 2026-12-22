// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package processresources

import (
	"testing"
	"time"

	"chimera.dev/resourcemonitor"
)

func TestObserverConsumesCorePolicy(t *testing.T) {
	o, err := NewObserver()
	if err != nil {
		t.Fatal(err)
	}
	if r := o.Snapshot(); r == nil || !r.Stale {
		t.Fatal("no observation treated as current")
	}
	sample := func(elapsed time.Duration, handles uint64, present bool) {
		t.Helper()
		s := resourcemonitor.Sample{Epoch: 1, Elapsed: elapsed}
		s.Gauges[resourcemonitor.OpenHandles] = resourcemonitor.Gauge{Value: handles, Present: present}
		if err := o.monitor.Record(s); err != nil {
			t.Fatal(err)
		}
	}
	sample(0, 0, true)
	for sec := 5; sec <= 35; sec += 5 {
		sample(time.Duration(sec)*time.Second, 128, true)
	}
	raw, err := o.monitor.Snapshot(1, 35*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r := project(raw)
	if r.OpenHandles.Status != resourcemonitor.SustainedGrowth || r.OpenHandles.Value == nil || *r.OpenHandles.Value != 128 || r.HeapBytes.Value != nil {
		t.Fatal("core policy result not projected", r)
	}
	sample(40*time.Second, 0, false)
	raw, err = o.monitor.Snapshot(1, 40*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r = project(raw)
	if r.OpenHandles.Status != resourcemonitor.Unknown || r.OpenHandles.Value != nil {
		t.Fatal("missing gauge reported as present")
	}
	raw, err = o.monitor.Snapshot(1, 51*time.Second)
	if err != nil || !project(raw).Stale {
		t.Fatal("expired sample reported as current", err)
	}
}

func TestObserverReadsLocalProcess(t *testing.T) {
	o, err := NewObserver()
	if err != nil {
		t.Fatal(err)
	}
	o.Observe()
	r := o.Snapshot()
	if r == nil || r.Stale || r.HeapBytes.Value == nil || r.Goroutines.Value == nil {
		t.Fatal("process resource observation unavailable")
	}
}
