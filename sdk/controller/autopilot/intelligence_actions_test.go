// SPDX-License-Identifier: Apache-2.0

package autopilot

import (
	"strings"
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/intelligence"
)

// load describes what the network does to each transport while the user
// downloads: the rate it lets through and the round trip probes see.
type load struct {
	kbps map[string]float64
	rtt  func(rung string, now time.Time) time.Duration
}

// runLoad is sim.run with byte counters and probes.
func (s *sim) runLoad(d time.Duration, l load) []Decision {
	var standby []Decision
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(2 * time.Second)
		alive := s.open[s.active]
		var probes []Probe
		if alive {
			s.rx += 148
			s.hs = s.now
			s.bytesRx += uint64(l.kbps[s.active] * 1000 / 8 * 2)
			probes = []Probe{{RTT: l.rtt(s.active, s.now)}}
		}
		dec := s.b.Observe(Observation{Now: s.now, LastHandshake: s.hs, Received: s.rx, TransportUp: true, Probes: probes, RxBytes: s.bytesRx + 1, TxBytes: s.bytesRx/20 + 1})
		if dec.Standby != "" {
			standby = append(standby, dec)
		}
		s.apply(dec)
	}
	return standby
}

func flat(ms int) func(string, time.Time) time.Duration {
	return func(string, time.Time) time.Duration { return time.Duration(ms) * time.Millisecond }
}

// A speed limit on direct UDP only: Autopilot notices the flat ceiling far
// below what the network carried, with the queue building behind it, and
// moves to a transport the limit does not catch.
func TestBandwidthCapMovesOffTheCappedTransport(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungDirect, RungQUIC, RungHTTP3, RungTLS)
	s.runLoad(time.Minute, load{kbps: map[string]float64{RungDirect: 90000}, rtt: flat(30)})
	if s.active != RungDirect {
		t.Fatalf("left a fast direct path: %v", s.history)
	}
	s.runLoad(2*time.Minute, load{
		kbps: map[string]float64{RungDirect: 1000, RungQUIC: 60000, RungHTTP3: 60000, RungTLS: 50000},
		rtt: func(r string, _ time.Time) time.Duration {
			if r == RungDirect {
				return 140 * time.Millisecond
			}
			return 32 * time.Millisecond
		}})
	if s.active == RungDirect {
		t.Fatalf("stayed on the capped transport: %v (%s)", s.history, s.b.Status(s.now).Assessment)
	}
	if st := s.b.Status(s.now); st.RateKbps < 10000 {
		t.Fatalf("not faster after moving: %+v", st)
	}
}

// Round trips creeping up for minutes: the next transport is checked early,
// long before the regular 3-7 minute standby check and without leaving.
func TestSlowDeclineChecksTheNextTransportEarly(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungDirect, RungQUIC, RungHTTP3, RungTLS)
	start := s.now
	standby := s.runLoad(4*time.Minute, load{rtt: func(_ string, now time.Time) time.Duration {
		return time.Duration(40+now.Sub(start).Seconds()/4) * time.Millisecond // +15 ms a minute
	}})
	if s.active != RungDirect {
		t.Fatalf("a slow decline made Autopilot leave: %v", s.history)
	}
	early := false
	for _, d := range standby {
		early = early || strings.Contains(d.Reason, "slowly getting worse")
	}
	if !early {
		t.Fatalf("no early check: %+v (%s)", standby, s.b.Status(s.now).Assessment)
	}
}

func TestMemoryIsSavedAgainDuringALongSession(t *testing.T) {
	mem := countingMem{memMap{}, new(int)}
	s := newSim(t, LadderOrder, mem, "home", RungDirect)
	s.runLoad(20*time.Minute, load{kbps: map[string]float64{RungDirect: 20000}, rtt: flat(30)})
	if *mem.saves < 3 {
		t.Fatalf("saved %d times in 20 minutes", *mem.saves)
	}
}

type countingMem struct {
	memMap
	saves *int
}

func (m countingMem) Remember(n string, r []byte) { *m.saves++; m.memMap.Remember(n, r) }

// Under traffic inspection the status carries an evolving Morph shape.
func TestInspectionStartsShapeEvolution(t *testing.T) {
	s := newSim(t, LadderOrder, nil, "", RungTLS)
	s.run(2 * time.Minute)
	// The QUIC carriers connect (standby checks), yet the tunnel through
	// them is dropped: inspection rather than a block.
	for _, r := range []string{RungQUIC, RungHTTP3} {
		s.b.intel.CarrierReachable(r)
		s.b.intel.NeverConnected(r)
	}
	s.run(time.Minute)
	st := s.b.Status(s.now)
	if st.Posture != intelligence.PostureEvolve || st.Shape == nil {
		t.Fatalf("no shape evolution under inspection: posture %s, threats %+v", st.Posture, st.Hypotheses)
	}
}
