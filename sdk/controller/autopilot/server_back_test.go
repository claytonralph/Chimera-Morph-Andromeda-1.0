// SPDX-License-Identifier: Apache-2.0

package autopilot

import (
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/intelligence"
)

// serverAway puts the brain where a server restart leaves it: every carrier
// failed while the server's TLS port refused connections, and direct UDP
// carries nothing, so every transport is cooling down.
func serverAway(t *testing.T) (*Brain, time.Time) {
	t.Helper()
	b, _ := New(LadderOrder[:4], Config{Rand: func() float64 { return 0.5 }}, nil, "")
	now := time.Unix(1_800_000_000, 0)
	b.Start(now)
	b.Activated(now)
	var d Decision
	for i := 0; i < 15 && !d.Switch; i++ {
		now = now.Add(2 * time.Second)
		d = b.Observe(Observation{Now: now, TransportUp: true})
	}
	refused := &intelligence.Diagnosis{LocalNetwork: true, ServerTCP: "refused"}
	now = now.Add(time.Second)
	b.Observe(Observation{Now: now, TransportUp: true, Diagnosis: refused})
	b.RaceResult(now, "", []CarrierCheck{{Rung: "quic", Err: "timeout"}, {Rung: "http3", Err: "timeout"}, {Rung: "tls", Err: "connection refused"}})
	if st := b.Status(now); st.Rungs[3].BackoffUntil == nil {
		t.Fatalf("tls not cooling down after failing: %+v", st.Rungs)
	}
	return b, now
}

// firstSwitch runs the brain for up to 20 s and returns the first switch.
func firstSwitch(b *Brain, now time.Time, diag *intelligence.Diagnosis) (Decision, time.Duration) {
	start := now
	for i := 0; i < 10; i++ {
		now = now.Add(2 * time.Second)
		d := b.Observe(Observation{Now: now, TransportUp: true, Diagnosis: diag})
		diag = nil
		if d.Switch {
			return d, now.Sub(start)
		}
	}
	return Decision{}, now.Sub(start)
}

// When the server's TLS port answers again, TLS is tried at once instead of
// after its cool-down: the failures were the server being away. Measured
// live: two minutes offline after a server restart under a UDP block.
func TestServerBackEndsTheTLSCoolDown(t *testing.T) {
	b, now := serverAway(t)
	d, after := firstSwitch(b, now, &intelligence.Diagnosis{LocalNetwork: true, ServerTCP: "open"})
	if !d.Switch || d.To != RungTLS {
		t.Fatalf("server answers again but tls was not tried within %v: %+v", after, d)
	}
	st := b.Status(now.Add(after))
	if st.Rungs[1].BackoffUntil == nil || st.Rungs[2].BackoffUntil == nil {
		t.Fatalf("UDP transports must keep their cool-downs (the network may block them): %+v", st.Rungs)
	}
}

// Without that evidence the cool-down stands.
func TestServerStillAwayKeepsTheTLSCoolDown(t *testing.T) {
	b, now := serverAway(t)
	if d, after := firstSwitch(b, now, &intelligence.Diagnosis{LocalNetwork: true, ServerTCP: "refused"}); d.Switch && d.To == RungTLS {
		t.Fatalf("tls retried after %v although the server still refuses: %+v", after, d)
	}
}
