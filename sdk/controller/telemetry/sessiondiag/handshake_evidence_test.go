// SPDX-License-Identifier: Apache-2.0

package sessiondiag

import (
	"context"
	"errors"
	"testing"
	"time"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	h "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/connectionhealth"
)

type handshakeSource struct {
	*source
	times []time.Time
	err   error
	reads int
}

func (s *handshakeSource) PeerHandshakes(context.Context, c.Generation) ([]time.Time, error) {
	s.reads++
	return append([]time.Time(nil), s.times...), s.err
}

func newCollector(t *testing.T) *Collector {
	t.Helper()
	o, err := NewCollector(h.Config{Freshness: 15 * time.Second, RequiredSuccesses: 2}, 64)
	must(t, err)
	return o
}

func collectorState(t *testing.T, o *Collector) h.Snapshot {
	t.Helper()
	v, err := o.Snapshot()
	must(t, err)
	return v
}

func TestHandshakeAuthenticatesButNeverMakesOperational(t *testing.T) {
	o := newCollector(t)
	src := &handshakeSource{source: startSource(1)}
	must(t, o.Observe(t.Context(), 1, src))
	if v := collectorState(t, o); v.State != h.Initialising {
		t.Fatalf("no handshake yet: %v", v.State)
	}
	src.times = []time.Time{time.Now().Add(-time.Second)}
	for i := 0; i < 3; i++ {
		must(t, o.Observe(t.Context(), 1, src))
	}
	v := collectorState(t, o)
	if v.State != h.Authenticated || !v.AuthenticatedInEpoch {
		t.Fatalf("handshake must authenticate: %+v", v)
	}
	if v.State == h.Operational || v.EvidenceFresh {
		t.Fatal("a handshake is not a data-path probe")
	}
	if src.reads != 2 {
		t.Fatalf("authenticated epoch must not be re-read, reads=%d", src.reads)
	}
}

func TestHandshakeWithoutSupportLeavesInitialising(t *testing.T) {
	o := newCollector(t)
	src := startSource(1) // plain source without handshake evidence
	src.health.State = c.StateAuthenticated
	must(t, o.Observe(t.Context(), 1, src))
	if v := collectorState(t, o); v.State != h.Initialising {
		t.Fatalf("backend enum alone must not authenticate: %v", v.State)
	}
}

func TestHandshakeIgnoresFutureAndErrors(t *testing.T) {
	o := newCollector(t)
	src := &handshakeSource{source: startSource(1), times: []time.Time{time.Now().Add(time.Hour)}}
	must(t, o.Observe(t.Context(), 1, src))
	if v := collectorState(t, o); v.State != h.Initialising {
		t.Fatalf("future handshake accepted: %v", v.State)
	}
	src.times, src.err = []time.Time{time.Now()}, errors.New("unavailable")
	must(t, o.Observe(t.Context(), 1, src))
	if v := collectorState(t, o); v.State != h.Initialising {
		t.Fatalf("handshake accepted despite read error: %v", v.State)
	}
}

func TestLaterEpochRequiresFreshHandshake(t *testing.T) {
	o := newCollector(t)
	old := time.Now().Add(-time.Second)
	src := &handshakeSource{source: startSource(1), times: []time.Time{old}}
	must(t, o.Observe(t.Context(), 1, src))
	if v := collectorState(t, o); !v.AuthenticatedInEpoch {
		t.Fatal("first epoch must accept the generation's handshake")
	}
	// Degradation opens a new epoch and clears authentication.
	src.transition(c.EventHealthChanged, c.StateDegraded)
	must(t, o.Observe(t.Context(), 1, src))
	v := collectorState(t, o)
	if v.AuthenticatedInEpoch || v.State != h.Degraded {
		t.Fatalf("old handshake must not re-authenticate a new epoch: %+v", v)
	}
	time.Sleep(5 * time.Millisecond)
	src.times = []time.Time{time.Now()}
	must(t, o.Observe(t.Context(), 1, src))
	v = collectorState(t, o)
	if !v.AuthenticatedInEpoch || v.State != h.Degraded {
		t.Fatalf("fresh handshake authenticates, but degradation stands until probes: %+v", v)
	}
}

func TestHandshakeAfterStopIsIgnored(t *testing.T) {
	o := newCollector(t)
	src := &handshakeSource{source: startSource(1)}
	must(t, o.Observe(t.Context(), 1, src))
	src.transition(c.EventStopped, c.StateDisconnected)
	src.times = []time.Time{time.Now()}
	must(t, o.Observe(t.Context(), 1, src))
	if v := collectorState(t, o); v.State != h.Disconnected || v.AuthenticatedInEpoch {
		t.Fatalf("stopped generation authenticated: %+v", v)
	}
}

func TestNewGenerationResetsHandshakeEvidence(t *testing.T) {
	o := newCollector(t)
	src := &handshakeSource{source: startSource(1), times: []time.Time{time.Now()}}
	must(t, o.Observe(t.Context(), 1, src))
	src.transition(c.EventStopped, c.StateDisconnected)
	must(t, o.Observe(t.Context(), 1, src))
	next := &handshakeSource{source: startSource(2)}
	must(t, o.Observe(t.Context(), 2, next))
	if v := collectorState(t, o); v.State != h.Initialising || v.AuthenticatedInEpoch {
		t.Fatalf("new generation inherited authentication: %+v", v)
	}
}
