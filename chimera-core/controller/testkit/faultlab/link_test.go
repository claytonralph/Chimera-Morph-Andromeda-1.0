// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package faultlab

import (
	"errors"
	"math"
	"sync"
	"testing"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func send(t *testing.T, l *Link, side Side, want DropReason) {
	t.Helper()
	got, err := l.Send(side)
	if err != nil || got != want {
		t.Fatal(side, got, want, err)
	}
}
func TestOneWayAndCompleteOutage(t *testing.T) {
	l := NewLink()
	send(t, l, Client, Delivered)
	send(t, l, Server, Delivered)
	must(t, l.SetPath(Server, false))
	send(t, l, Client, Delivered)
	send(t, l, Server, PathDown)
	must(t, l.SetPath(Client, false))
	send(t, l, Client, PathDown)
	send(t, l, Server, PathDown)
	must(t, l.SetPath(Client, true))
	must(t, l.SetPath(Server, true))
	send(t, l, Client, Delivered)
	send(t, l, Server, Delivered)
	s := l.Snapshot()
	if s.Client.Sent != 4 || s.Client.Received != 2 || s.Client.Dropped != 1 || s.Server.Sent != 4 || s.Server.Received != 3 || s.Server.Dropped != 2 {
		t.Fatal(s)
	}
}
func TestWorkerDeathAndFailedRebind(t *testing.T) {
	l := NewLink()
	must(t, l.StopReceiver(Client))
	send(t, l, Client, Delivered)
	send(t, l, Server, ReceiverStopped)
	must(t, l.FailNextOpens(Client, 2))
	for i := 0; i < 2; i++ {
		if !errors.Is(l.Rebind(Client), ErrRebind) {
			t.Fatal("open not failed")
		}
		send(t, l, Server, ReceiverStopped)
	}
	must(t, l.Rebind(Client))
	send(t, l, Server, Delivered)
	s := l.Snapshot()
	if s.Client.RebindAttempts != 3 || s.Client.OpensToFail != 0 || !s.Client.ReceiverUp || s.Client.Received != 1 {
		t.Fatal(s)
	}
}
func TestRebindDoesNotRepairPath(t *testing.T) {
	l := NewLink()
	must(t, l.SetPath(Server, false))
	must(t, l.StopReceiver(Client))
	send(t, l, Server, PathDown)
	must(t, l.Rebind(Client))
	send(t, l, Server, PathDown)
	must(t, l.SetPath(Server, true))
	send(t, l, Server, Delivered)
}
func TestInvalidInputsAndZeroValue(t *testing.T) {
	l := NewLink()
	before := l.Snapshot()
	if !errors.Is(l.SetPath(0, false), ErrSide) || !errors.Is(l.StopReceiver(3), ErrSide) || !errors.Is(l.FailNextOpens(3, 1), ErrSide) || !errors.Is(l.Rebind(0), ErrSide) || !errors.Is(l.FailNextOpens(Client, MaxInjectedFailures+1), ErrFaultCount) {
		t.Fatal("invalid accepted")
	}
	if _, err := l.Send(255); !errors.Is(err, ErrSide) {
		t.Fatal(err)
	}
	if l.Snapshot() != before {
		t.Fatal("invalid inputs mutated fixture")
	}
	var zero Link
	if _, err := zero.Send(Client); !errors.Is(err, ErrUninitialised) {
		t.Fatal(err)
	}
	if !errors.Is(zero.Rebind(Client), ErrUninitialised) {
		t.Fatal("zero rebind")
	}
}
func TestCounterOverflowNoPartialMutation(t *testing.T) {
	l := NewLink()
	l.endpoints[1].Received = math.MaxUint64
	before := l.Snapshot()
	if _, err := l.Send(Client); !errors.Is(err, ErrLimit) || l.Snapshot() != before {
		t.Fatal(err, l.Snapshot())
	}
	l.endpoints[0].RebindAttempts = math.MaxUint64
	before = l.Snapshot()
	if err := l.Rebind(Client); !errors.Is(err, ErrLimit) || l.Snapshot() != before {
		t.Fatal(err)
	}
	l.endpoints[0].Sent = math.MaxUint64
	before = l.Snapshot()
	if _, err := l.Send(Client); !errors.Is(err, ErrLimit) || l.Snapshot() != before {
		t.Fatal(err)
	}
	l = NewLink()
	must(t, l.SetPath(Client, false))
	l.endpoints[0].Dropped = math.MaxUint64
	before = l.Snapshot()
	if _, err := l.Send(Client); !errors.Is(err, ErrLimit) || l.Snapshot() != before {
		t.Fatal(err)
	}
}
func TestRepeatedFaultCycles(t *testing.T) {
	l := NewLink()
	for i := 0; i < 1000; i++ {
		must(t, l.StopReceiver(Client))
		send(t, l, Server, ReceiverStopped)
		must(t, l.FailNextOpens(Client, 1))
		if !errors.Is(l.Rebind(Client), ErrRebind) {
			t.Fatal("open not failed")
		}
		must(t, l.Rebind(Client))
		send(t, l, Client, Delivered)
		send(t, l, Server, Delivered)
	}
	s := l.Snapshot()
	if s.Client.RebindAttempts != 2000 || s.Client.Received != 1000 || s.Server.Dropped != 1000 || s.Server.Received != 1000 {
		t.Fatal(s)
	}
}
func TestConcurrentCounters(t *testing.T) {
	l := NewLink()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				if r, e := l.Send(Client); e != nil || r != Delivered {
					t.Error(r, e)
				}
				if r, e := l.Send(Server); e != nil || r != Delivered {
					t.Error(r, e)
				}
				_ = l.Snapshot()
			}
		}()
	}
	wg.Wait()
	s := l.Snapshot()
	if s.Client.Sent != 8000 || s.Server.Sent != 8000 || s.Client.Received != 8000 || s.Server.Received != 8000 {
		t.Fatal(s)
	}
}
