// SPDX-License-Identifier: Apache-2.0

package diagnostics

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

var epoch = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

func journal(t *testing.T, capacity int) *Journal {
	t.Helper()
	j, err := New(capacity)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Begin(1, epoch); err != nil {
		t.Fatal(err)
	}
	return j
}

func record(t *testing.T, j *Journal, o Observation) {
	t.Helper()
	if err := j.Record(o); err != nil {
		t.Fatal(err)
	}
}

func TestCapacityAndZeroValue(t *testing.T) {
	for _, c := range []int{-1, 0, MaxCapacity + 1} {
		if _, err := New(c); !errors.Is(err, ErrCapacity) {
			t.Fatalf("capacity %d: %v", c, err)
		}
	}
	var j Journal
	if !errors.Is(j.Begin(1, epoch), ErrCapacity) {
		t.Fatal("zero-value accepted")
	}
	if len(j.Snapshot().Events) != 0 {
		t.Fatal("zero-value events")
	}
}

func TestBoundedChronologicalRing(t *testing.T) {
	j := journal(t, 3)
	for i := 1; i <= 9; i++ {
		record(t, j, Observation{Generation: 1, At: epoch.Add(time.Duration(i) * time.Second), Component: Backend, Kind: CountersObserved, RxBytes: uint64(i)})
	}
	s := j.Snapshot()
	if s.Accepted != 10 || s.Evicted != 7 || len(s.Events) != 3 {
		t.Fatalf("wrong ring stats: %+v", s)
	}
	for i, e := range s.Events {
		if e.Sequence != uint64(8+i) || e.Counters.RxBytes != uint64(7+i) {
			t.Fatalf("wrong order: %+v", e)
		}
	}
}

func TestGenerationAndClosedRejection(t *testing.T) {
	j := journal(t, 8)
	if !errors.Is(j.Begin(1, epoch), ErrGeneration) {
		t.Fatal("reused generation")
	}
	if !errors.Is(j.Record(Observation{Generation: 2, At: epoch, Component: Backend, Kind: HandshakeObserved}), ErrGeneration) {
		t.Fatal("future generation")
	}
	if err := j.End(1, epoch); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(j.End(1, epoch), ErrClosed) {
		t.Fatal("duplicate end")
	}
	if !errors.Is(j.Record(Observation{Generation: 1, At: epoch, Component: Backend, Kind: HandshakeObserved}), ErrClosed) {
		t.Fatal("late event")
	}
	if !j.Snapshot().Closed {
		t.Fatal("not closed")
	}
	if err := j.Begin(2, epoch.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(j.Record(Observation{Generation: 1, At: epoch.Add(time.Hour), Component: Backend, Kind: HandshakeObserved}), ErrGeneration) {
		t.Fatal("stale event")
	}
	s := j.Snapshot()
	if s.Closed || s.Generation != 2 || s.Accepted != 1 || s.Evicted != 0 || len(s.Events) != 1 || s.Events[0].Kind != Started {
		t.Fatalf("wrong reset: %+v", s)
	}
}

func TestTimeValidationAndStableOrdering(t *testing.T) {
	j := journal(t, 8)
	for _, at := range []time.Time{{}, epoch.Add(-time.Second), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if !errors.Is(j.Record(Observation{Generation: 1, At: at, Component: Backend, Kind: HandshakeObserved}), ErrTime) {
			t.Fatalf("accepted time %v", at)
		}
	}
	for i := 0; i < 2; i++ {
		record(t, j, Observation{Generation: 1, At: epoch.In(time.FixedZone("not exported", 3600)), Component: Backend, Kind: HandshakeObserved})
	}
	s := j.Snapshot()
	if s.Accepted != 3 || s.Events[1].Sequence != 2 || s.Events[2].Sequence != 3 || s.Events[1].At.Location() != time.UTC {
		t.Fatalf("wrong ordering: %+v", s)
	}
}

func TestRejectUntrustedTextAndInvalidPayloads(t *testing.T) {
	j := journal(t, 16)
	secret := "PRIVATE-KEY-OR-SESSION-TOKEN"
	bad := []Observation{
		{Component: Component(secret), Kind: HandshakeObserved},
		{Component: Backend, Kind: Kind(secret)},
		{Component: Backend, Kind: WorkerStopped, Reason: Reason(secret)},
		{Component: Backend, Kind: WorkerStopped},
		{Component: Backend, Kind: HandshakeObserved, Reason: Timeout},
		{Component: Backend, Kind: HandshakeObserved, RxBytes: 1},
		{Component: Probe, Kind: ProbeFailed, Reason: Timeout, ExchangeMillis: 1},
		{Component: Controller, Kind: Stopped},
		{Component: Controller, Kind: Started},
	}
	for _, o := range bad {
		o.Generation = 1
		o.At = epoch
		if !errors.Is(j.Record(o), ErrEvent) {
			t.Fatalf("accepted %#v", o)
		}
	}
	b, err := json.Marshal(j.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret) || j.Snapshot().Accepted != 1 {
		t.Fatal("rejected event retained")
	}
}

func TestRecoveryAndProbeAreDistinctEvidence(t *testing.T) {
	j := journal(t, 16)
	events := []Observation{
		{Component: Backend, Kind: HandshakeObserved},
		{Component: Backend, Kind: WorkerStopped, Reason: IOFailure},
		{Component: Recovery, Kind: RecoveryStarted},
		{Component: Recovery, Kind: RebindSucceeded},
		{Component: Probe, Kind: ProbeFailed, Reason: Timeout},
		{Component: Recovery, Kind: RecoveryFailed, Reason: Unavailable},
		{Component: Recovery, Kind: RecoveryExhausted, Reason: Exhausted},
		{Component: Probe, Kind: ProbeSucceeded, ExchangeMillis: 160},
	}
	for _, o := range events {
		o.Generation = 1
		o.At = epoch
		record(t, j, o)
	}
	s := j.Snapshot()
	if s.Events[4].Kind != "rebind_succeeded_unverified" || s.Events[4].ExchangeMillis != nil || s.Events[5].Reason != Timeout || *s.Events[8].ExchangeMillis != 160 {
		t.Fatalf("evidence conflated: %+v", s)
	}
}

func TestSnapshotIsolation(t *testing.T) {
	j := journal(t, 8)
	record(t, j, Observation{Generation: 1, At: epoch, Component: Backend, Kind: CountersObserved, RxBytes: 540})
	record(t, j, Observation{Generation: 1, At: epoch, Component: Probe, Kind: ProbeSucceeded, ExchangeMillis: 160})
	s := j.Snapshot()
	s.Events[0].Kind = Stopped
	s.Events[1].Counters.RxBytes = 999
	*s.Events[2].ExchangeMillis = 999
	current := j.Snapshot()
	if current.Events[0].Kind != Started || current.Events[1].Counters.RxBytes != 540 || *current.Events[2].ExchangeMillis != 160 {
		t.Fatal("snapshot can mutate journal")
	}
}

func TestBundleContainsOnlyFixedEntryAndSchema(t *testing.T) {
	j := journal(t, 8)
	record(t, j, Observation{Generation: 1, At: epoch, Component: Backend, Kind: CountersObserved, RxBytes: 540, TxBytes: 12580})
	var b bytes.Buffer
	if err := j.WriteBundle(&b); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(z.File) != 1 || z.File[0].Name != "diagnostics.json" {
		t.Fatalf("unexpected entries: %v", z.File)
	}
	r, err := z.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var decoded Snapshot
	if err := json.NewDecoder(r).Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, j.Snapshot()) {
		t.Fatalf("snapshot mismatch: %+v", decoded)
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestBundlePropagatesWriteError(t *testing.T) {
	j := journal(t, 8)
	if err := j.WriteBundle(failedWriter{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("lost error: %v", err)
	}
	if j.WriteBundle(nil) == nil {
		t.Fatal("nil writer accepted")
	}
}

func TestConcurrentRecordingAndExport(t *testing.T) {
	j := journal(t, 64)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 200; k++ {
				if err := j.Record(Observation{Generation: 1, At: epoch, Component: Backend, Kind: CountersObserved, RxBytes: uint64(k)}); err != nil {
					t.Error(err)
				}
				if k%20 == 0 {
					if err := j.WriteBundle(io.Discard); err != nil {
						t.Error(err)
					}
				}
			}
		}()
	}
	wg.Wait()
	s := j.Snapshot()
	if s.Accepted != 1601 || s.Evicted != 1537 || len(s.Events) != 64 {
		t.Fatalf("wrong counters: %+v", s)
	}
	for i := 1; i < len(s.Events); i++ {
		if s.Events[i].Sequence != s.Events[i-1].Sequence+1 {
			t.Fatal("lost order")
		}
	}
}

func TestLargeRingAndBoundedBundle(t *testing.T) {
	j := journal(t, MaxCapacity)
	for i := 0; i < 50000; i++ {
		record(t, j, Observation{Generation: 1, At: epoch, Component: Backend, Kind: CountersObserved, RxBytes: uint64(i), TxBytes: uint64(i) * 2})
	}
	s := j.Snapshot()
	if len(s.Events) != MaxCapacity || s.Accepted != 50001 || s.Evicted != 50001-MaxCapacity || s.Events[0].Sequence != 50002-MaxCapacity {
		t.Fatalf("wrong bound: accepted=%d evicted=%d retained=%d", s.Accepted, s.Evicted, len(s.Events))
	}
	var b bytes.Buffer
	if err := j.WriteBundle(&b); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(z.File) != 1 || z.File[0].UncompressedSize64 > 2*1024*1024 {
		t.Fatal("diagnostic output exceeded test ceiling")
	}
}
