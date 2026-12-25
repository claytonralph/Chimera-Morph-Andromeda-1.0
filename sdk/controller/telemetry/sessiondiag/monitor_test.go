// SPDX-License-Identifier: Apache-2.0

package sessiondiag

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	h "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/connectionhealth"
	d "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/telemetry/diagnostics"
	"testing"
	"time"
)

func lab(t *testing.T) (*Monitor, h.Scope, time.Time) {
	t.Helper()
	m, e := New(h.Config{Freshness: time.Second, RequiredSuccesses: 2}, 32)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	s, e := m.Begin(1, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Event(c.Event{Generation: 1, Sequence: 1, Kind: c.EventStarted, State: c.StateInitialised}, now); e != nil {
		t.Fatal(e)
	}
	return m, s, now
}
func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func state(t *testing.T, m *Monitor, at time.Time, want h.State) h.Snapshot {
	t.Helper()
	s, e := m.Read(at)
	if e != nil || s.State != want {
		t.Fatalf("health=%+v err=%v want=%s", s, e, want)
	}
	return s
}
func TestCanonicalBridgeNeverTrustsCountersOrBackendHealth(t *testing.T) {
	m, s, now := lab(t)
	must(t, m.Health(c.Health{Generation: 1, State: c.StateVerifiedDataplane, AuthenticatedAt: now, CountersAvailable: true, LocalRXBytes: 999, LocalTXBytes: 888}, now))
	state(t, m, now, h.Initialising)
	if _, e := m.IssueProbe(s, now); !errors.Is(e, h.ErrTransition) {
		t.Fatal(e)
	}
	must(t, m.Authenticate(s, now))
	state(t, m, now, h.Authenticated)
	for i := 0; i < 2; i++ {
		ticket, e := m.IssueProbe(s, now)
		must(t, e)
		must(t, m.CompleteProbe(ticket, h.Success, now))
	}
	state(t, m, now, h.Operational)
	ticket, e := m.IssueProbe(s, now)
	must(t, e)
	must(t, m.Health(c.Health{Generation: 1, State: c.StateRecovering}, now))
	state(t, m, now, h.Recovering)
	must(t, m.Health(c.Health{Generation: 1, State: c.StateReboundUnverified}, now))
	fresh := state(t, m, now, h.Degraded)
	if e = m.CompleteProbe(ticket, h.Success, now); !errors.Is(e, h.ErrScope) {
		t.Fatal(e)
	}
	if fresh.Scope == s {
		t.Fatal("epoch not invalidated")
	}
	must(t, m.Health(c.Health{Generation: 1, State: c.StateAuthenticated, AuthenticatedAt: now}, now))
	state(t, m, now, h.Degraded)
}
func TestLateSuccessJournalledUnknownAndEventGap(t *testing.T) {
	m, s, now := lab(t)
	must(t, m.Authenticate(s, now))
	ticket, e := m.IssueProbe(s, now)
	must(t, e)
	now = now.Add(2 * time.Second)
	must(t, m.CompleteProbe(ticket, h.Success, now))
	state(t, m, now, h.Degraded)
	var buf bytes.Buffer
	must(t, m.WriteBundle(&buf))
	z, e := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	must(t, e)
	if len(z.File) != 1 || z.File[0].Name != "diagnostics.json" {
		t.Fatal("unexpected export")
	}
	r, e := z.File[0].Open()
	must(t, e)
	defer r.Close()
	var v d.Snapshot
	must(t, json.NewDecoder(r).Decode(&v))
	if v.Events[len(v.Events)-1].Kind != d.ProbeUnknown {
		t.Fatal(v.Events)
	}
	if e = m.Event(c.Event{Generation: 1, Sequence: 3, Kind: c.EventStopped, State: c.StateDisconnected}, now); !errors.Is(e, c.ErrEventGap) {
		t.Fatal(e)
	}
	if _, e = m.Read(now); !errors.Is(e, ErrEvidence) {
		t.Fatal(e)
	}
	_, e = m.Begin(2, now)
	must(t, e)
	state(t, m, now, h.Initialising)
}
func TestTerminalBackendAndStaleGeneration(t *testing.T) {
	m, s, now := lab(t)
	must(t, m.Event(c.Event{Generation: 1, Sequence: 2, Kind: c.EventFailed, State: c.StateFailed}, now))
	state(t, m, now, h.Failed)
	if e := m.Authenticate(s, now); !errors.Is(e, h.ErrScope) {
		t.Fatal(e)
	}
	must(t, m.Event(c.Event{Generation: 1, Sequence: 3, Kind: c.EventStopped, State: c.StateDisconnected}, now))
	state(t, m, now, h.Disconnected)
	_, e := m.Begin(2, now)
	must(t, e)
	if e = m.Health(c.Health{Generation: 1, State: c.StateVerifiedDataplane}, now); !errors.Is(e, h.ErrScope) {
		t.Fatal(e)
	}
	state(t, m, now, h.Initialising)
}
