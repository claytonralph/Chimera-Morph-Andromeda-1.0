// SPDX-License-Identifier: Apache-2.0

package resourcemonitor

import (
	"errors"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"
)

func policy() Policy {
	return Policy{Rules: [MetricCount]Rule{{Growth: 10, Ceiling: 100}, {Growth: 3, Ceiling: 20}, {}}, Consecutive: 3, SustainedFor: 2 * time.Second, MaxGap: 2 * time.Second, History: 4}
}
func makeMonitor(t *testing.T) *Monitor {
	t.Helper()
	m, e := New(policy())
	if e != nil {
		t.Fatal(e)
	}
	if e = m.StartEpoch(1); e != nil {
		t.Fatal(e)
	}
	return m
}
func sample(epoch uint64, sec int, heap uint64, present bool) Sample {
	return Sample{Epoch: epoch, Elapsed: time.Duration(sec) * time.Second, Gauges: [MetricCount]Gauge{{heap, present}, {5, true}, {7, true}}}
}
func put(t *testing.T, m *Monitor, s Sample) {
	t.Helper()
	if e := m.Record(s); e != nil {
		t.Fatal(e)
	}
}
func read(t *testing.T, m *Monitor, epoch uint64, sec int) Report {
	t.Helper()
	r, e := m.Snapshot(epoch, time.Duration(sec)*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func expect(t *testing.T, m *Monitor, sec int, want Status) {
	t.Helper()
	r := read(t, m, 1, sec)
	if got := r.Metrics[HeapBytes].Status; got != want {
		t.Fatalf("at %d: got %s want %s", sec, got, want)
	}
}

func TestPolicy(t *testing.T) {
	for i, mutate := range []func(*Policy){func(p *Policy) { p.History = 0 }, func(p *Policy) { p.History = 4097 }, func(p *Policy) { p.Consecutive = 1 }, func(p *Policy) { p.SustainedFor = 0 }, func(p *Policy) { p.MaxGap = -1 }, func(p *Policy) { p.Rules = [MetricCount]Rule{} }} {
		p := policy()
		mutate(&p)
		if _, e := New(p); !errors.Is(e, ErrPolicy) {
			t.Fatalf("case %d: %v", i, e)
		}
	}
}
func TestGrowthAndRecovery(t *testing.T) {
	m := makeMonitor(t)
	expect(t, m, 0, Unknown)
	for i, v := range []uint64{10, 20, 20, 20, 9, 100, 99, 10} {
		put(t, m, sample(1, i, v, true))
		expect(t, m, i, []Status{Normal, Watching, Watching, SustainedGrowth, Normal, CeilingExceeded, Watching, Normal}[i])
	}
	r := read(t, m, 1, 7)
	if r.Metrics[OpenHandles].Status != Unmonitored || r.Metrics[HeapBytes].Baseline.Value != 10 {
		t.Fatal(r)
	}
}
func TestDurationAndCount(t *testing.T) {
	m := makeMonitor(t)
	put(t, m, sample(1, 0, 10, true))
	for _, d := range []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond} {
		s := sample(1, 0, 21, true)
		s.Elapsed = d
		put(t, m, s)
	}
	r, e := m.Snapshot(1, 3*time.Millisecond)
	if e != nil || r.Metrics[HeapBytes].Status != Watching {
		t.Fatal(r, e)
	}
	s := sample(1, 0, 21, true)
	s.Elapsed = 2*time.Second + time.Millisecond
	put(t, m, s)
	r, e = m.Snapshot(1, s.Elapsed)
	if e != nil || r.Metrics[HeapBytes].Status != SustainedGrowth {
		t.Fatal(r, e)
	}
}
func TestMissingGapAndStaleness(t *testing.T) {
	m := makeMonitor(t)
	put(t, m, sample(1, 0, 10, true))
	put(t, m, sample(1, 1, 21, true))
	put(t, m, sample(1, 2, 21, true))
	put(t, m, sample(1, 3, 0, false))
	expect(t, m, 3, Unknown)
	put(t, m, sample(1, 4, 21, true))
	expect(t, m, 4, Watching)
	put(t, m, sample(1, 5, 21, true))
	put(t, m, sample(1, 6, 21, true))
	expect(t, m, 6, SustainedGrowth)
	expect(t, m, 8, SustainedGrowth)
	expect(t, m, 9, Unknown)
	if !read(t, m, 1, 9).Stale {
		t.Fatal("not stale")
	}
	put(t, m, sample(1, 10, 21, true))
	expect(t, m, 10, Watching)
	if read(t, m, 1, 10).Metrics[HeapBytes].Baseline.Value != 10 {
		t.Fatal("lost baseline")
	}
}

func TestOverflowAndZero(t *testing.T) {
	p := policy()
	p.Rules[HeapBytes] = Rule{Growth: 10}
	m, e := New(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.StartEpoch(1); e != nil {
		t.Fatal(e)
	}
	put(t, m, sample(1, 0, math.MaxUint64-2, true))
	put(t, m, sample(1, 1, 0, true))
	expect(t, m, 1, Normal)
	put(t, m, sample(1, 2, math.MaxUint64, true))
	expect(t, m, 2, Normal)
	m = makeMonitor(t)
	put(t, m, sample(1, 0, 0, true))
	put(t, m, sample(1, 1, math.MaxUint64, true))
	expect(t, m, 1, CeilingExceeded)
}

func TestRuntimeSample(t *testing.T) {
	s := RuntimeSample(7, time.Second)
	if s.Epoch != 7 || s.Elapsed != time.Second || !s.Gauges[HeapBytes].Present || !s.Gauges[Goroutines].Present || s.Gauges[Goroutines].Value == 0 || s.Gauges[OpenHandles].Present {
		t.Fatal(s)
	}
}
func TestIndependentMetrics(t *testing.T) {
	m := makeMonitor(t)
	for i := 0; i < 4; i++ {
		s := sample(1, i, 10, true)
		if i > 0 {
			s.Gauges[Goroutines].Value = 10
		}
		put(t, m, s)
	}
	r := read(t, m, 1, 3)
	if r.Metrics[HeapBytes].Status != Normal || r.Metrics[Goroutines].Status != SustainedGrowth {
		t.Fatal(r)
	}
}
func TestSimulatedEndurance(t *testing.T) {
	m := makeMonitor(t)
	for epoch := uint64(1); epoch <= 100; epoch++ {
		if epoch > 1 {
			if e := m.StartEpoch(epoch); e != nil {
				t.Fatal(e)
			}
		}
		for sec := 0; sec < 100; sec++ {
			v := uint64(10)
			if sec >= 50 {
				v = 25
			}
			put(t, m, sample(epoch, sec, v, true))
			r := read(t, m, epoch, sec)
			want := Normal
			if sec >= 50 {
				want = Watching
			}
			if sec >= 52 {
				want = SustainedGrowth
			}
			if r.Metrics[HeapBytes].Status != want {
				t.Fatal(epoch, sec, r)
			}
		}
	}
}

func TestEpochAndAtomicRejection(t *testing.T) {
	m := makeMonitor(t)
	put(t, m, sample(1, 1, 10, true))
	before := read(t, m, 1, 1)
	hist := m.History()
	for _, tc := range []struct {
		s Sample
		e error
	}{{sample(2, 2, 10, true), ErrEpoch}, {sample(1, 1, 10, true), ErrTime}, {sample(1, 0, 10, true), ErrTime}, {sample(1, 2, 10, false), ErrGauge}} {
		if e := m.Record(tc.s); !errors.Is(e, tc.e) {
			t.Fatal(e)
		}
		if read(t, m, 1, 1) != before || !reflect.DeepEqual(hist, m.History()) {
			t.Fatal("partial mutation")
		}
	}
	if e := m.StartEpoch(1); !errors.Is(e, ErrEpoch) {
		t.Fatal(e)
	}
	if e := m.StartEpoch(2); e != nil {
		t.Fatal(e)
	}
	if len(m.History()) != 0 || !read(t, m, 2, 0).Stale {
		t.Fatal("reset failed")
	}
	put(t, m, sample(2, 0, 90, true))
	if read(t, m, 2, 0).Metrics[HeapBytes].Baseline.Value != 90 {
		t.Fatal("wrong baseline")
	}
	if _, e := m.Snapshot(1, 0); !errors.Is(e, ErrEpoch) {
		t.Fatal(e)
	}
}

func TestHistoryBoundedDetached(t *testing.T) {
	m := makeMonitor(t)
	for i := 0; i < 10000; i++ {
		put(t, m, sample(1, i, uint64(i), true))
	}
	h := m.History()
	if len(h) != 4 || h[0].Elapsed != 9996*time.Second || h[3].Elapsed != 9999*time.Second {
		t.Fatal(h)
	}
	h[0].Elapsed = 0
	if m.History()[0].Elapsed == 0 {
		t.Fatal("alias")
	}
}

func TestConcurrentReaders(t *testing.T) {
	m := makeMonitor(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				_, e := m.Snapshot(1, 1000*time.Second)
				if e != nil {
					t.Error(e)
					return
				}
				_ = m.History()
			}
		}()
	}
	for i := 0; i < 1000; i++ {
		put(t, m, sample(1, i, 10, true))
	}
	wg.Wait()
}
