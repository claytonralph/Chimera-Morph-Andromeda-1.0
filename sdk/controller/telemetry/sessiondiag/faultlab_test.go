// SPDX-License-Identifier: Apache-2.0

// Original Chimera engineering contribution.
package sessiondiag

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	h "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/connectionhealth"
	f "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/testkit/faultlab"
)

// Exercise the real canonical diagnostic bridge, not merely the health tracker.
// Faults and packet outcomes remain simulated; no backend recovery is claimed.
func TestCanonicalBridgeScriptedFaultRecovery(t *testing.T) {
	m, s, now := lab(t)
	link := f.NewLink()
	var seq uint64 = 1
	var stale h.Ticket
	var script []f.Step
	var at time.Duration
	add := func(name string, fn func(time.Time) error) {
		at += time.Millisecond
		script = append(script, f.Step{At: at, Name: name, Do: fn})
	}
	expect := func(want h.State) func(time.Time) error {
		return func(at time.Time) error {
			v, e := m.Read(at)
			if e != nil {
				return e
			}
			if v.State != want {
				return fmt.Errorf("state %s, expected %s", v.State, want)
			}
			s = v.Scope
			return nil
		}
	}
	event := func(next c.State) func(time.Time) error {
		return func(at time.Time) error {
			seq++
			return m.Event(c.Event{Generation: 1, Sequence: seq, Kind: c.EventHealthChanged, State: next}, at)
		}
	}
	probe := func(at time.Time) error {
		ticket, e := m.IssueProbe(s, at)
		if e != nil {
			return e
		}
		result, e := link.Send(f.Client)
		if e != nil {
			return e
		}
		outcome := h.Failure
		if result == f.Delivered {
			result, e = link.Send(f.Server)
			if e != nil {
				return e
			}
			if result == f.Delivered {
				outcome = h.Success
			}
		}
		return m.CompleteProbe(ticket, outcome, at)
	}
	authenticate := func(at time.Time) error { return m.Authenticate(s, at) }
	add("authenticate", authenticate)
	add("probe", probe)
	add("probe", probe)
	add("operational", expect(h.Operational))
	for i := 0; i < 500; i++ {
		add("pending", func(at time.Time) error { var e error; stale, e = m.IssueProbe(s, at); return e })
		add("receiver-death", func(time.Time) error { return link.StopReceiver(f.Client) })
		add("recovering", event(c.StateRecovering))
		add("recovering-health", expect(h.Recovering))
		add("stale-success", func(at time.Time) error {
			if e := m.CompleteProbe(stale, h.Success, at); !errors.Is(e, h.ErrScope) {
				return fmt.Errorf("stale completion: %v", e)
			}
			return nil
		})
		add("rebind-failure", func(time.Time) error {
			if e := link.FailNextOpens(f.Client, 1); e != nil {
				return e
			}
			if e := link.Rebind(f.Client); !errors.Is(e, f.ErrRebind) {
				return fmt.Errorf("expected injected open failure: %v", e)
			}
			return nil
		})
		add("rebind-success", func(time.Time) error { return link.Rebind(f.Client) })
		add("rebound", event(c.StateReboundUnverified))
		add("not-operational", expect(h.Degraded))
		add("backend-counter-claim", func(at time.Time) error {
			return m.Health(c.Health{Generation: 1, State: c.StateVerifiedDataplane, CountersAvailable: true, LocalRXBytes: 999, LocalTXBytes: 999}, at)
		})
		add("still-degraded", expect(h.Degraded))
		add("authenticate", authenticate)
		add("probe", probe)
		add("probe", probe)
		add("operational", expect(h.Operational))
	}
	trace, e := f.Run(context.Background(), now, script)
	if e != nil {
		t.Fatal(e)
	}
	if len(trace) != len(script) {
		t.Fatal("incomplete trace")
	}
}
