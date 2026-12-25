// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
// This optional test requires the separately supplied P02 contribution.
package faultlab_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	h "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/connectionhealth"
	f "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/testkit/faultlab"
)

func TestP02ScriptedFaultRecovery(t *testing.T) {
	tracker, err := h.New(h.Config{Freshness: 5 * time.Second, RequiredSuccesses: 2})
	if err != nil {
		t.Fatal(err)
	}
	link := f.NewLink()
	var scope h.Scope
	var old h.Ticket
	var steps []f.Step
	var at time.Duration
	add := func(name string, fn func(time.Time) error) {
		steps = append(steps, f.Step{At: at, Name: name, Do: fn})
		at += time.Millisecond
	}
	observe := func(signal h.Signal) func(time.Time) error {
		return func(now time.Time) error { var e error; scope, e = tracker.Observe(scope, signal, now); return e }
	}
	expect := func(want h.State) func(time.Time) error {
		return func(now time.Time) error {
			s, e := tracker.Read(now)
			if e != nil {
				return e
			}
			if s.State != want {
				return fmt.Errorf("health %s, expected %s", s.State, want)
			}
			return nil
		}
	}
	probe := func(now time.Time) error {
		ticket, e := tracker.IssueProbe(scope, now)
		if e != nil {
			return e
		}
		r, e := link.Send(f.Client)
		if e != nil {
			return e
		}
		out := h.Failure
		if r == f.Delivered {
			r, e = link.Send(f.Server)
			if e != nil {
				return e
			}
			if r == f.Delivered {
				out = h.Success
			}
		}
		return tracker.CompleteProbe(ticket, out, now)
	}
	add("begin", func(now time.Time) error { var e error; scope, e = tracker.Begin(1, now); return e })
	add("handshake", observe(h.HandshakeObserved))
	add("auth-only", expect(h.Authenticated))
	add("probe-one", probe)
	add("probe-two", probe)
	add("operational", expect(h.Operational))
	for i := 0; i < 100; i++ {
		add("one-way-outage", func(time.Time) error { return link.SetPath(f.Server, false) })
		add("failed-probe", probe)
		add("degraded-on-loss", expect(h.Degraded))
		add("restore-path", func(time.Time) error { return link.SetPath(f.Server, true) })
		add("probe-one", probe)
		add("probe-two", probe)
		add("operational", expect(h.Operational))
		add("complete-outage", func(time.Time) error {
			if e := link.SetPath(f.Client, false); e != nil {
				return e
			}
			return link.SetPath(f.Server, false)
		})
		add("failed-probe", probe)
		add("degraded-on-blackout", expect(h.Degraded))
		add("restore-paths", func(time.Time) error {
			if e := link.SetPath(f.Client, true); e != nil {
				return e
			}
			return link.SetPath(f.Server, true)
		})
		add("probe-one", probe)
		add("probe-two", probe)
		add("operational", expect(h.Operational))
		add("queue-old-probe", func(now time.Time) error { var e error; old, e = tracker.IssueProbe(scope, now); return e })
		add("kill-receiver", func(time.Time) error { return link.StopReceiver(f.Client) })
		add("worker-stopped", observe(h.ReceiveWorkerStopped))
		add("degraded-on-stop", expect(h.Degraded))
		add("recover", observe(h.RecoveryStarted))
		add("recovering", expect(h.Recovering))
		add("inject-open-failure", func(time.Time) error { return link.FailNextOpens(f.Client, 1) })
		add("rebind-fails", func(time.Time) error {
			e := link.Rebind(f.Client)
			if !errors.Is(e, f.ErrRebind) {
				return fmt.Errorf("expected injected open failure, got %v", e)
			}
			return nil
		})
		add("recovery-failed", observe(h.RecoveryFailed))
		add("retry", observe(h.RecoveryStarted))
		add("rebind-succeeds", func(time.Time) error { return link.Rebind(f.Client) })
		add("rebound", observe(h.RebindSucceeded))
		add("rebound-is-not-healthy", expect(h.Degraded))
		add("delayed-old-success", func(now time.Time) error {
			e := tracker.CompleteProbe(old, h.Success, now)
			if !errors.Is(e, h.ErrScope) {
				return fmt.Errorf("old ticket not rejected: %v", e)
			}
			return nil
		})
		add("handshake", observe(h.HandshakeObserved))
		add("probe-one", probe)
		add("still-degraded", expect(h.Degraded))
		add("probe-two", probe)
		add("operational", expect(h.Operational))
	}
	add("worker-stopped", observe(h.ReceiveWorkerStopped))
	add("recover", observe(h.RecoveryStarted))
	add("exhausted", observe(h.RecoveryExhausted))
	add("terminal-failed", expect(h.Failed))
	trace, err := f.Run(context.Background(), time.Unix(1700000000, 0).UTC(), steps)
	if err != nil || len(trace) != len(steps) {
		t.Fatal(err, len(trace), len(steps))
	}
	snap := link.Snapshot()
	if snap.Client.RebindAttempts != 200 || snap.Client.OpensToFail != 0 {
		t.Fatal(snap)
	}
	t.Logf("%d virtual steps: 100 one-way outages, 100 complete outages, 100 receiver failures, 100 failed opens, 100 successful opens, 100 stale completions, one explicit exhaustion signal", len(trace))
}
