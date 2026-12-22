// SPDX-License-Identifier: Apache-2.0

package main

import (
	"chimera.dev/contracts"
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func directFixture() (*appServer, *shutdownManager, chan struct{}) {
	m := &shutdownManager{}
	done := make(chan struct{})
	a := &appServer{manager: m, backendDone: func() <-chan struct{} { return done }, logs: NewLogStore(10)}
	return a, m, done
}
func directConnect(t *testing.T, a *appServer) {
	t.Helper()
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if err := a.connectManaged("fixture", "tun"); err != nil {
		t.Fatal(err)
	}
}
func waitDirect(t *testing.T, a *appServer, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second * 3)
	for time.Now().Before(deadline) {
		a.lifecycleMu.Lock()
		ok := condition()
		a.lifecycleMu.Unlock()
		if ok {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("lifecycle observation timed out")
}
func TestDirectBackendExitUsesCleanup(t *testing.T) {
	a, m, done := directFixture()
	directConnect(t, a)
	close(done)
	waitDirect(t, a, func() bool { return m.disconnects == 1 && a.directWatchStop == nil })
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if a.directCleanupFailed {
		t.Fatal("clean shutdown marked failed")
	}
}
func TestDirectBackendCleanupFailureBlocksReplacement(t *testing.T) {
	a, m, done := directFixture()
	m.err = errors.New("fixture cleanup failure")
	directConnect(t, a)
	close(done)
	waitDirect(t, a, func() bool { return a.directCleanupFailed })
	w := httptest.NewRecorder()
	a.status(w, httptest.NewRequest("GET", "/api/status", nil))
	if !strings.Contains(w.Body.String(), "cleanup_failed") {
		t.Fatal(w.Body.String())
	}
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if err := a.connectManaged("fixture", "tun"); err == nil || m.connects != 1 {
		t.Fatal("replacement admitted")
	}
	if m.disconnects != 1 {
		t.Fatal("incorrect cleanup count")
	}
}
func TestDirectRetiredObservationCannotStopNewSession(t *testing.T) {
	a, m, done := directFixture()
	directConnect(t, a)
	a.lifecycleMu.Lock()
	old := a.directWatchStop
	if err := a.disconnectManaged(); err != nil {
		a.lifecycleMu.Unlock()
		t.Fatal(err)
	}
	newDone := make(chan struct{})
	a.backendDone = func() <-chan struct{} { return newDone }
	if err := a.connectManaged("fixture", "tun"); err != nil {
		a.lifecycleMu.Unlock()
		t.Fatal(err)
	}
	a.lifecycleMu.Unlock()
	close(done)
	a.watchDirect(done, old)
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if m.disconnects != 1 || a.directWatchStop == nil {
		t.Fatal("retired observer affected replacement")
	}
	if err := a.disconnectManaged(); err != nil {
		t.Fatal(err)
	}
}
func TestDirectMissingSignalRollsBack(t *testing.T) {
	a, m, _ := directFixture()
	a.backendDone = func() <-chan struct{} { return nil }
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if err := a.connectManaged("fixture", "tun"); err == nil || m.disconnects != 1 || a.directWatchStop != nil {
		t.Fatal("missing signal accepted")
	}
}

func TestDirectAlreadyEndedAtAdmission(t *testing.T) {
	a, m, done := directFixture()
	close(done)
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if err := a.connectManaged("fixture", "tun"); err == nil || m.disconnects != 1 || a.directWatchStop != nil {
		t.Fatalf("ended session admitted: %v", err)
	}
}

func TestDirectManualCleanupFailureIsSticky(t *testing.T) {
	a, m, _ := directFixture()
	directConnect(t, a)
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	m.err = errors.New("uncertain cleanup")
	if err := a.disconnectManaged(); err == nil || !a.directCleanupFailed {
		t.Fatal("failure not retained")
	}
	m.err = nil
	if err := a.disconnectManaged(); err != nil {
		t.Fatal(err)
	}
	if err := a.connectManaged("fixture", "tun"); err == nil || m.connects != 1 {
		t.Fatal("replacement after uncertain cleanup")
	}
}

// The backend may report failed rollback during initial admission.
// A later status change cannot make that same host admit another session.
func TestFailedAdmissionLatchesCleanupGate(t *testing.T) {
	m := &failedAdmissionManager{}
	a := &appServer{manager: m}
	if err := a.connectManaged("fixture", "tun"); err == nil || !a.directCleanupFailed {
		t.Fatal("cleanup gate not latched", err)
	}
	m.uncertain = false
	if err := a.connectManaged("fixture", "tun"); err == nil || m.connects != 1 {
		t.Fatal("replacement admitted", err)
	}
}

type failedAdmissionManager struct {
	uncertain bool
	connects  int
}

func (m *failedAdmissionManager) Connect(string, string) error {
	m.connects++
	m.uncertain = true
	return errors.New("fixture failed rollback")
}
func (m *failedAdmissionManager) Disconnect() error { return nil }
func (m *failedAdmissionManager) Status() contracts.Status {
	if m.uncertain {
		return contracts.Status{ConnectionState: "cleanup_failed"}
	}
	return contracts.Status{ConnectionState: "disconnected"}
}

type contradictoryAdmissionFixture struct {
	failedAdmissionManager
	evidence contracts.Status
}

func (m *contradictoryAdmissionFixture) ConnectContext(_ context.Context, _, _ string) error {
	m.connects++
	return errors.New("fixture admission failed")
}
func (m *contradictoryAdmissionFixture) Status() contracts.Status { return m.evidence }

func TestFailedAdmissionContradictoryEvidenceBlocksReplacement(t *testing.T) {
	for _, evidence := range []contracts.Status{
		{Active: true}, {Connected: true}, {RuntimeEvidenceAvailable: true}, {Carrier: contracts.CarrierStatus{Running: true}},
	} {
		m := &contradictoryAdmissionFixture{evidence: evidence}
		a := &appServer{manager: m}
		if err := a.connectManaged("fixture", "tun"); err == nil || !a.directCleanupFailed {
			t.Fatal("contradictory resource evidence not retained")
		}
		m.evidence = contracts.Status{ConnectionState: "disconnected"}
		if err := a.connectManaged("fixture", "tun"); err == nil || m.connects != 1 {
			t.Fatal("replacement admitted after contradictory evidence")
		}
	}
}
