// SPDX-License-Identifier: Apache-2.0

package connectionhealth

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func newLab(t *testing.T) (*Tracker, Scope) {
	t.Helper()
	h, e := New(Config{10 * time.Second, 2})
	if e != nil {
		t.Fatal(e)
	}
	s, e := h.Begin(1, start)
	if e != nil {
		t.Fatal(e)
	}
	return h, s
}
func signal(t *testing.T, h *Tracker, s Scope, k Signal, at time.Time) Scope {
	t.Helper()
	n, e := h.Observe(s, k, at)
	if e != nil {
		t.Fatal(e)
	}
	return n
}
func issue(t *testing.T, h *Tracker, s Scope, at time.Time) Ticket {
	t.Helper()
	p, e := h.IssueProbe(s, at)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func complete(t *testing.T, h *Tracker, p Ticket, o Outcome, at time.Time) {
	t.Helper()
	if e := h.CompleteProbe(p, o, at); e != nil {
		t.Fatal(e)
	}
}
func expect(t *testing.T, h *Tracker, at time.Time, want State) Snapshot {
	t.Helper()
	v, e := h.Read(at)
	if e != nil || v.State != want {
		t.Fatalf("got %+v %v want %v", v, e, want)
	}
	return v
}
func exchange(t *testing.T, h *Tracker, s Scope, at time.Time, o Outcome) {
	t.Helper()
	complete(t, h, issue(t, h, s, at), o, at)
}
func healthy(t *testing.T, h *Tracker, s Scope, at time.Time) {
	t.Helper()
	signal(t, h, s, HandshakeObserved, at)
	exchange(t, h, s, at, Success)
	exchange(t, h, s, at, Success)
	expect(t, h, at, Operational)
}

func TestHandshakeNotHealth(t *testing.T) {
	h, s := newLab(t)
	expect(t, h, start, Initialising)
	signal(t, h, s, HandshakeObserved, start)
	expect(t, h, start, Authenticated)
	exchange(t, h, s, start, Success)
	expect(t, h, start, Authenticated)
	exchange(t, h, s, start, Success)
	expect(t, h, start, Operational)
}
func TestOriginalFieldPattern(t *testing.T) {
	h, s := newLab(t)
	signal(t, h, s, HandshakeObserved, start)
	exchange(t, h, s, start, Success)
	for i := 1; i <= 42; i++ {
		at := start.Add(time.Duration(i) * 5 * time.Second)
		exchange(t, h, s, at, Failure)
		v := expect(t, h, at, Degraded)
		if v.ConsecutiveSuccesses != 0 || v.EvidenceFresh {
			t.Fatal(v)
		}
	}
}
func TestFreshnessAndClockReversal(t *testing.T) {
	h, s := newLab(t)
	healthy(t, h, s, start)
	expect(t, h, start.Add(10*time.Second), Operational)
	expect(t, h, start.Add(10*time.Second+1), Degraded)
	if _, e := h.Read(start); !errors.Is(e, ErrTime) {
		t.Fatal(e)
	}
	at := start.Add(11 * time.Second)
	exchange(t, h, s, at, Success)
	expect(t, h, at, Degraded)
	exchange(t, h, s, at, Success)
	expect(t, h, at, Operational)
}
func TestRecoveryEpoch(t *testing.T) {
	h, s := newLab(t)
	healthy(t, h, s, start)
	p := issue(t, h, s, start)
	n := signal(t, h, s, ReceiveWorkerStopped, start)
	expect(t, h, start, Degraded)
	if e := h.CompleteProbe(p, Success, start); !errors.Is(e, ErrScope) {
		t.Fatal(e)
	}
	n = signal(t, h, n, RecoveryStarted, start)
	expect(t, h, start, Recovering)
	if _, e := h.IssueProbe(n, start); !errors.Is(e, ErrTransition) {
		t.Fatal(e)
	}
	n = signal(t, h, n, RebindSucceeded, start)
	expect(t, h, start, Degraded)
	if _, e := h.IssueProbe(n, start); !errors.Is(e, ErrTransition) {
		t.Fatal(e)
	}
	healthy(t, h, n, start)
}
func TestRecoveryFailureExhaustion(t *testing.T) {
	h, s := newLab(t)
	n := signal(t, h, s, RecoveryStarted, start)
	n = signal(t, h, n, RecoveryFailed, start)
	expect(t, h, start, Degraded)
	n = signal(t, h, n, RecoveryStarted, start)
	n = signal(t, h, n, RecoveryExhausted, start)
	expect(t, h, start, Failed)
	if _, e := h.Observe(n, HandshakeObserved, start); !errors.Is(e, ErrTransition) {
		t.Fatal(e)
	}
	signal(t, h, n, Stopped, start)
	expect(t, h, start, Disconnected)
	if _, e := h.Begin(1, start); !errors.Is(e, ErrScope) {
		t.Fatal(e)
	}
	if _, e := h.Begin(2, start); e != nil {
		t.Fatal(e)
	}
	expect(t, h, start, Initialising)
}
func TestNetworkAndSecurityInvalidate(t *testing.T) {
	h, s := newLab(t)
	healthy(t, h, s, start)
	p := issue(t, h, s, start)
	s = signal(t, h, s, NetworkChanged, start)
	expect(t, h, start, Degraded)
	if e := h.CompleteProbe(p, Success, start); !errors.Is(e, ErrScope) {
		t.Fatal(e)
	}
	healthy(t, h, s, start)
	s = signal(t, h, s, SecurityBlocked, start)
	expect(t, h, start, Failed)
	if _, e := h.IssueProbe(s, start); !errors.Is(e, ErrTransition) {
		t.Fatal(e)
	}
}
func TestSupersededDuplicateForeignTicket(t *testing.T) {
	h, s := newLab(t)
	signal(t, h, s, HandshakeObserved, start)
	p := issue(t, h, s, start)
	q := issue(t, h, s, start)
	if e := h.CompleteProbe(p, Success, start); !errors.Is(e, ErrProbe) {
		t.Fatal(e)
	}
	other, os := newLab(t)
	signal(t, other, os, HandshakeObserved, start)
	_ = issue(t, other, os, start)
	_ = issue(t, other, os, start)
	if e := other.CompleteProbe(q, Success, start); !errors.Is(e, ErrProbe) {
		t.Fatal(e)
	}
	complete(t, h, q, Success, start)
	if e := h.CompleteProbe(q, Success, start); !errors.Is(e, ErrProbe) {
		t.Fatal(e)
	}
	expect(t, h, start, Authenticated)
}
func TestPendingExpiryAndLateResult(t *testing.T) {
	h, s := newLab(t)
	healthy(t, h, s, start)
	p := issue(t, h, s, start)
	at := start.Add(11 * time.Second)
	v := expect(t, h, at, Degraded)
	if v.ProbePending {
		t.Fatal(v)
	}
	if e := h.CompleteProbe(p, Success, at); !errors.Is(e, ErrProbe) {
		t.Fatal(e)
	}
	p = issue(t, h, s, at)
	at = at.Add(11 * time.Second)
	complete(t, h, p, Success, at)
	expect(t, h, at, Degraded)
}
func TestUnknownAndFailureResetStreak(t *testing.T) {
	h, s := newLab(t)
	healthy(t, h, s, start)
	exchange(t, h, s, start, Unknown)
	expect(t, h, start, Degraded)
	exchange(t, h, s, start, Success)
	expect(t, h, start, Degraded)
	exchange(t, h, s, start, Failure)
	exchange(t, h, s, start, Success)
	expect(t, h, start, Degraded)
	exchange(t, h, s, start, Success)
	expect(t, h, start, Operational)
}
func TestNewGenerationRejectsOldResults(t *testing.T) {
	h, s := newLab(t)
	healthy(t, h, s, start)
	p := issue(t, h, s, start)
	n, e := h.Begin(2, start)
	if e != nil {
		t.Fatal(e)
	}
	if e = h.CompleteProbe(p, Success, start); !errors.Is(e, ErrScope) {
		t.Fatal(e)
	}
	if _, e = h.Observe(s, Stopped, start); !errors.Is(e, ErrScope) {
		t.Fatal(e)
	}
	healthy(t, h, n, start)
}
func TestInvalidInputs(t *testing.T) {
	for _, c := range []Config{{0, 1}, {25 * time.Hour, 1}, {time.Second, 0}, {time.Second, 17}} {
		if _, e := New(c); !errors.Is(e, ErrConfig) {
			t.Fatal(c, e)
		}
	}
	h, s := newLab(t)
	if _, e := h.Observe(s, Signal(255), start); !errors.Is(e, ErrTransition) {
		t.Fatal(e)
	}
	if _, e := h.Observe(s, HandshakeObserved, start.Add(-1)); !errors.Is(e, ErrTime) {
		t.Fatal(e)
	}
	if _, e := h.Observe(s, RebindSucceeded, start); !errors.Is(e, ErrTransition) {
		t.Fatal(e)
	}
	signal(t, h, s, HandshakeObserved, start)
	p := issue(t, h, s, start)
	if e := h.CompleteProbe(p, Outcome(255), start); !errors.Is(e, ErrProbe) {
		t.Fatal(e)
	}
	complete(t, h, p, Success, start)
	expect(t, h, start, Authenticated)
	var zero Tracker
	if _, e := zero.Read(start); !errors.Is(e, ErrConfig) {
		t.Fatal(e)
	}
}
func TestConcurrentReadAndProbe(t *testing.T) {
	h, s := newLab(t)
	healthy(t, h, s, start)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				p, e := h.IssueProbe(s, start)
				if e != nil {
					t.Error(e)
					return
				}
				e = h.CompleteProbe(p, Success, start)
				if e != nil && !errors.Is(e, ErrProbe) {
					t.Error(e)
					return
				}
				v, e := h.Read(start)
				if e != nil || v.State != Operational {
					t.Errorf("%+v %v", v, e)
					return
				}
			}
		}()
	}
	wg.Wait()
	expect(t, h, start, Operational)
}
func TestRepeatedFaultRecovery(t *testing.T) {
	h, s := newLab(t)
	for i := 0; i < 1000; i++ {
		healthy(t, h, s, start)
		p := issue(t, h, s, start)
		s = signal(t, h, s, ReceiveWorkerStopped, start)
		s = signal(t, h, s, RecoveryStarted, start)
		s = signal(t, h, s, RebindSucceeded, start)
		if e := h.CompleteProbe(p, Success, start); !errors.Is(e, ErrScope) {
			t.Fatal(e)
		}
		expect(t, h, start, Degraded)
	}
}

// Replay only relative timing and probe outcomes from the owner field trace.
// This is an offline state-machine replay, not execution of VPN traffic.
func TestRecordedFieldTrace(t *testing.T) {
	data, e := os.ReadFile("testdata/field-stall.json")
	if e != nil {
		t.Fatal(e)
	}
	var rows []struct {
		ElapsedMS int64 `json:"elapsed_ms"`
		Success   bool  `json:"success"`
	}
	if e = json.Unmarshal(data, &rows); e != nil {
		t.Fatal(e)
	}
	if len(rows) != 43 {
		t.Fatal(len(rows))
	}
	for _, required := range []uint8{1, 2} {
		h, e := New(Config{15 * time.Second, required})
		if e != nil {
			t.Fatal(e)
		}
		s, e := h.Begin(1, start)
		if e != nil {
			t.Fatal(e)
		}
		signal(t, h, s, HandshakeObserved, start)
		successes, operational := 0, 0
		for _, row := range rows {
			at := start.Add(time.Duration(row.ElapsedMS) * time.Millisecond)
			o := Failure
			if row.Success {
				o = Success
				successes++
			}
			exchange(t, h, s, at, o)
			v, e := h.Read(at)
			if e != nil {
				t.Fatal(e)
			}
			if v.State == Operational {
				operational++
			}
			if !row.Success && v.State != Degraded {
				t.Fatalf("failed probe reported %s", v.State)
			}
		}
		if successes != 1 || operational != int(2-required) {
			t.Fatalf("required=%d successes=%d operational=%d", required, successes, operational)
		}
		expect(t, h, start.Add(time.Duration(rows[len(rows)-1].ElapsedMS)*time.Millisecond), Degraded)
	}
}
