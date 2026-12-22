// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"chimera.dev/contracts"
)

type shutdownManager struct {
	err                   error
	disconnects, connects int
}

func (m *shutdownManager) Connect(string, string) error { m.connects++; return nil }
func (m *shutdownManager) Disconnect() error            { m.disconnects++; return m.err }
func (m *shutdownManager) Status() contracts.Status     { return contracts.Status{} }

func TestStage12QuitRejectsFailedCleanup(t *testing.T) {
	m := &shutdownManager{err: errors.New("cleanup failed")}
	a := &appServer{manager: m}
	w := httptest.NewRecorder()
	a.quit(w, httptest.NewRequest(http.MethodPost, "/api/quit", nil))
	if w.Code != 500 || !strings.Contains(w.Body.String(), "cleanup failed") || a.closing || m.disconnects != 1 {
		t.Fatalf("unexpected response %d %q", w.Code, w.Body.String())
	}
}
func TestStage12ClosingBlocksReconnect(t *testing.T) {
	m := &shutdownManager{}
	a := &appServer{manager: m}
	started, err := a.beginShutdown()
	if err != nil || !started {
		t.Fatal(started, err)
	}
	started, err = a.beginShutdown()
	if err != nil || started || m.disconnects != 1 {
		t.Fatal(started, err, m.disconnects)
	}
	w := httptest.NewRecorder()
	a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"some config"}`)))
	if w.Code != 409 || m.connects != 0 {
		t.Fatal(w.Code, m.connects)
	}
}

func TestSignalCleanupFailureAllowsExplicitRetry(t *testing.T) {
	failure := errors.New("cleanup failed")
	m := &shutdownManager{err: failure}
	a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
	signals := make(chan os.Signal)
	reported := make(chan error)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		a.handleShutdownSignals(context.Background(), signals, func(err error) { reported <- err })
	}()
	signals <- os.Interrupt
	if err := <-reported; !errors.Is(err, failure) {
		t.Fatal(err)
	}
	a.lifecycleMu.Lock()
	if a.closing || !a.directCleanupFailed {
		a.lifecycleMu.Unlock()
		t.Fatal("failed cleanup lost ownership gate")
	}
	m.err = nil
	a.lifecycleMu.Unlock()
	signals <- os.Interrupt
	<-finished
	if err := <-a.shutdownDone; err != nil {
		t.Fatal(err)
	}
	if m.disconnects != 2 || !a.closing || !a.directCleanupFailed {
		t.Fatal("retry did not preserve sticky failure state")
	}
}

type failedListener struct{ err error }

func (l failedListener) Accept() (net.Conn, error) { return nil, l.err }
func (l failedListener) Close() error              { return nil }
func (l failedListener) Addr() net.Addr            { return &net.TCPAddr{} }

func TestUnexpectedListenerFailureAttemptsCleanup(t *testing.T) {
	failure := errors.New("listener failed")
	m := &shutdownManager{}
	a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
	if err := a.serveUntilShutdown(failedListener{failure}); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if m.disconnects != 1 || !a.closing {
		t.Fatal("cleanup not performed")
	}
}

func TestUnexpectedListenerFailureReportsUnconfirmedCleanup(t *testing.T) {
	failure := errors.New("listener failed")
	cleanup := errors.New("cleanup failed")
	m := &shutdownManager{err: cleanup}
	a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
	err := a.serveUntilShutdown(failedListener{failure})
	if !errors.Is(err, failure) || !errors.Is(err, cleanup) {
		t.Fatal(err)
	}
	if m.disconnects != 1 || a.closing || !a.directCleanupFailed {
		t.Fatal("cleanup failure misrepresented")
	}
}

func TestClosedHTTPServerWithoutOwnerDoesNotWaitForever(t *testing.T) {
	for _, cleanupFails := range []bool{false, true} {
		m := &shutdownManager{}
		if cleanupFails {
			m.err = errors.New("fixture cleanup failure")
		}
		a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
		if err := a.server.Close(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- a.serveUntilShutdown(failedListener{errors.New("unused listener")}) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "closed before application shutdown") || (cleanupFails && !errors.Is(err, m.err)) {
				t.Fatal("unexpected result", err)
			}
			if m.disconnects != 1 || a.closing == cleanupFails || a.directCleanupFailed != cleanupFails {
				t.Fatal("cleanup result was not preserved")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("closed HTTP server blocked awaiting an unowned shutdown")
		}
	}
}

func TestClosedHTTPServerWithOwnerUsesPublishedResult(t *testing.T) {
	m := &shutdownManager{}
	a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
	started, err := a.beginShutdown()
	if err != nil || !started {
		t.Fatal("could not establish shutdown ownership", err)
	}
	a.shutdown()
	if err := a.serveUntilShutdown(failedListener{errors.New("unused listener")}); err != nil || m.disconnects != 1 {
		t.Fatal("owned shutdown did not consume result", err)
	}
}
