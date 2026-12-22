// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The caller can stop reading at the first response byte. Neither success
// nor error delivery may retain ownership of the application lifecycle lock.
type blockedLifecycleWriter struct {
	*httptest.ResponseRecorder
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (w *blockedLifecycleWriter) Write(b []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return w.ResponseRecorder.Write(b)
}

func TestLifecycleResponseDoesNotHoldResourceLock(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		connect, closing, fail bool
	}{
		{name: "connect_success", connect: true},
		{name: "connect_conflict", connect: true, closing: true},
		{name: "disconnect_success"},
		{name: "disconnect_failure", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &shutdownManager{}
			if tc.fail {
				m.err = errors.New("cleanup failed")
			}
			a := &appServer{manager: m, closing: tc.closing}
			w := &blockedLifecycleWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
			done := make(chan struct{})
			go func() {
				defer close(done)
				if tc.connect {
					a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"fixture"}`)))
				} else {
					a.disconnect(w, httptest.NewRequest(http.MethodPost, "/api/disconnect", nil))
				}
			}()
			defer func() { close(w.release); <-done }()
			select {
			case <-w.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("response not reached")
			}
			if !a.lifecycleMu.TryLock() {
				t.Fatal("HTTP writer retains lifecycle lock")
			}
			defer a.lifecycleMu.Unlock()
			if tc.fail && !a.directCleanupFailed {
				t.Fatal("cleanup failure gate lost")
			}
		})
	}
}

func TestCancelledConnectBeforeAdmissionDoesNotAcquireResources(t *testing.T) {
	m := &shutdownManager{}
	a := &appServer{manager: m}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"fixture"}`)).WithContext(ctx)
	w := httptest.NewRecorder()
	a.connect(w, r)
	if w.Code != http.StatusRequestTimeout || m.connects != 0 {
		t.Fatalf("cancelled admission: %d / %d", w.Code, m.connects)
	}
}

func TestQuitSchedulesShutdownBeforeResponseDelivery(t *testing.T) {
	m := &shutdownManager{}
	a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
	w := &blockedLifecycleWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() { defer close(done); a.quit(w, httptest.NewRequest(http.MethodPost, "/api/quit", nil)) }()
	defer func() { close(w.release); <-done }()
	select {
	case <-w.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("response not reached")
	}
	select {
	case err := <-a.shutdownDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP writer blocked shutdown scheduling")
	}
	if !a.closing || m.disconnects != 1 {
		t.Fatal("cleanup was not confirmed before quit")
	}
}

func TestAuthenticatedErrorsNeverCached(t *testing.T) {
	a := &appServer{origin: "http://127.0.0.1:12345", token: strings.Repeat("a", 64)}
	h := a.authorized(a.connect)
	r := httptest.NewRequest(http.MethodPost, a.origin+"/api/connect", strings.NewReader(`{"config":""}`))
	r.Header.Set("Origin", a.origin)
	r.Header.Set("Authorization", "Bearer "+a.token)
	w := httptest.NewRecorder()
	h(w, r)
	if w.Code != http.StatusBadRequest || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, w.Header())
	}
}

func TestStatusDoesNotQueueBehindLifecycle(t *testing.T) {
	a := &appServer{manager: &shutdownManager{}}
	a.lifecycleMu.Lock()
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.status(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	}()
	select {
	case <-done:
		a.lifecycleMu.Unlock()
	case <-time.After(time.Second):
		a.lifecycleMu.Unlock()
		<-done
		t.Fatal("status queued behind lifecycle")
	}
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" || !strings.Contains(w.Body.String(), "application lifecycle busy") {
		t.Fatalf("unexpected busy response: %d %q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.status(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status did not recover: %d %q", w.Code, w.Body.String())
	}
}

func TestStatusResponseDoesNotHoldResourceLock(t *testing.T) {
	a := &appServer{manager: &shutdownManager{}}
	w := &blockedLifecycleWriter{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.status(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	}()
	defer func() { close(w.release); <-done }()
	select {
	case <-w.entered:
	case <-time.After(time.Second):
		t.Fatal("response not reached")
	}
	if !a.lifecycleMu.TryLock() {
		t.Fatal("status writer retains lifecycle lock")
	}
	a.lifecycleMu.Unlock()
}
