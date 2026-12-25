// SPDX-License-Identifier: Apache-2.0

// Original private Chimera laboratory contribution.
package faultlab

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"

	health "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/connectionhealth"
)

// Model-only: abstract delivery attempts and synthetic probe outcomes. No claim
// that the production carrier detects the loss, jitter or worker failure.
func TestTitanSeededHealthFaultReplay(t *testing.T) {
	const cycles = 100
	replay := func(seed int64) ([]Record, Snapshot, health.Snapshot) {
		rng := rand.New(rand.NewSource(seed))
		l := NewLink()
		h, e := health.New(health.Config{Freshness: time.Second, RequiredSuccesses: 2})
		must(t, e)
		scope, e := h.Begin(1, anchor)
		must(t, e)
		scope, e = h.Observe(scope, health.HandshakeObserved, anchor)
		must(t, e)
		var old, latest health.Ticket
		var script []Step
		add := func(at time.Duration, name string, do func(time.Time) error) {
			script = append(script, Step{At: at, Name: name, Do: do})
		}
		expectState := func(at time.Time, want health.State) error {
			s, e := h.Read(at)
			if e != nil {
				return e
			}
			if s.State != want {
				return fmt.Errorf("state %s want %s", s.State, want)
			}
			return nil
		}
		issue := func(at time.Time) (health.Ticket, error) { return h.IssueProbe(scope, at) }
		for i := 0; i < cycles; i++ {
			base := time.Duration(i) * 100 * time.Millisecond
			jitter := time.Duration(1+rng.Intn(3)) * time.Millisecond
			add(base, "one-way-blackout", func(at time.Time) error { return l.SetPath(Server, false) })
			add(base+time.Millisecond, "failed-roundtrip", func(at time.Time) error {
				a, e := l.Send(Client)
				if e != nil {
					return e
				}
				b, e := l.Send(Server)
				if e != nil {
					return e
				}
				if a != Delivered || b != PathDown {
					return errors.New("wrong direction of loss")
				}
				p, e := issue(at)
				if e != nil {
					return e
				}
				if e = h.CompleteProbe(p, health.Failure, at); e != nil {
					return e
				}
				return expectState(at, health.Degraded)
			})
			add(base+5*time.Millisecond, "restore-path", func(at time.Time) error { return l.SetPath(Server, true) })
			add(base+10*time.Millisecond, "delayed-probe-issued", func(at time.Time) error { var e error; old, e = issue(at); return e })
			add(base+12*time.Millisecond, "newer-probe-issued", func(at time.Time) error { var e error; latest, e = issue(at); return e })
			add(base+15*time.Millisecond+jitter, "newer-completes-first", func(at time.Time) error {
				for _, side := range []Side{Client, Server} {
					r, e := l.Send(side)
					if e != nil {
						return e
					}
					if r != Delivered {
						return errors.New("restored path not delivered")
					}
				}
				if e := h.CompleteProbe(latest, health.Success, at); e != nil {
					return e
				}
				return expectState(at, health.Degraded)
			})
			add(base+22*time.Millisecond, "reordered-and-duplicate-results", func(at time.Time) error {
				for _, p := range []health.Ticket{old, latest} {
					if e := h.CompleteProbe(p, health.Success, at); !errors.Is(e, health.ErrProbe) {
						return fmt.Errorf("obsolete callback accepted: %v", e)
					}
				}
				return expectState(at, health.Degraded)
			})
			add(base+30*time.Millisecond, "fresh-roundtrip", func(at time.Time) error {
				for _, side := range []Side{Client, Server} {
					r, e := l.Send(side)
					if e != nil {
						return e
					}
					if r != Delivered {
						return errors.New("fresh roundtrip lost")
					}
				}
				p, e := issue(at)
				if e != nil {
					return e
				}
				if e = h.CompleteProbe(p, health.Success, at); e != nil {
					return e
				}
				return expectState(at, health.Operational)
			})
		}
		trace, e := Run(context.Background(), anchor, script)
		must(t, e)
		end := anchor.Add(time.Duration(cycles) * 100 * time.Millisecond)
		final, e := h.Read(end)
		must(t, e)
		s := l.Snapshot()
		if len(trace) != 8*cycles || s.Client.Sent != 3*cycles || s.Server.Sent != 3*cycles || s.Server.Dropped != cycles || s.Client.Received != 2*cycles || s.Server.Received != 3*cycles || final.State != health.Operational {
			t.Fatal(len(trace), s, final)
		}
		return trace, s, final
	}
	a, as, ah := replay(20261130)
	b, bs, bh := replay(20261130)
	if !reflect.DeepEqual(a, b) || as != bs || ah != bh {
		t.Fatal("same seed diverged")
	}
}
