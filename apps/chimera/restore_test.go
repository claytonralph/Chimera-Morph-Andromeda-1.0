// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type restoreFixture struct {
	app      *appServer
	manager  *ordinaryLifecycleFixture
	left     bool
	restores int
	fail     error
}

func newRestoreFixture() *restoreFixture {
	f := &restoreFixture{manager: &ordinaryLifecycleFixture{}, left: true}
	f.app = &appServer{manager: f.manager, origin: "http://127.0.0.1:12345", token: strings.Repeat("a", 64), backendDone: func() <-chan struct{} { return f.manager.done }}
	f.app.blockLeftBehind = func() (bool, error) { return f.left, nil }
	f.app.restoreHost = func() error {
		f.restores++
		if f.fail == nil {
			f.left = false
		}
		return f.fail
	}
	f.app.refreshBlockedLocked()
	return f
}

func (f *restoreFixture) call(method string, auth bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, f.app.origin+"/api/restore", nil)
	r.Header.Set("Origin", f.app.origin)
	if auth {
		r.Header.Set("Authorization", "Bearer "+f.app.token)
	}
	w := httptest.NewRecorder()
	f.app.authorized(f.app.restore)(w, r)
	return w
}

func (f *restoreFixture) blocked() bool {
	f.app.lifecycleMu.Lock()
	defer f.app.lifecycleMu.Unlock()
	return f.app.statusLocked().BlockedByEarlierSession
}

func TestRestoreRemovesOnlyALeftoverBlock(t *testing.T) {
	f := newRestoreFixture()
	if !f.blocked() {
		t.Fatal("leftover block not reported")
	}
	if w := f.call(http.MethodPost, false); w.Code != http.StatusUnauthorized || f.restores != 0 {
		t.Fatal("unauthenticated restore", w.Code)
	}
	if w := f.call(http.MethodGet, true); w.Code != http.StatusMethodNotAllowed || f.restores != 0 {
		t.Fatal("GET must not change anything", w.Code)
	}
	w := f.call(http.MethodPost, true)
	var s map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &s) != nil || s["blocked_by_earlier_session"] != false || f.restores != 1 {
		t.Fatal(w.Code, w.Body.String(), f.restores)
	}
}

func TestRestoreNeverRunsUnderASession(t *testing.T) {
	f := newRestoreFixture()
	if err := f.app.connectManagedContext(t.Context(), "fixture", ""); err != nil {
		t.Fatal(err)
	}
	if f.blocked() {
		t.Fatal("a running session's own kill switch reported as a leftover")
	}
	if w := f.call(http.MethodPost, true); w.Code != http.StatusConflict || f.restores != 0 {
		t.Fatal("restore under a live session", w.Code)
	}
	f.left = false
	// As the app does: the session's watcher shares this state.
	f.app.lifecycleMu.Lock()
	err := f.app.disconnectManaged()
	f.app.lifecycleMu.Unlock()
	if err != nil || f.blocked() {
		t.Fatal("clean disconnect reported a leftover", err)
	}
}

func TestRestoreFailureKeepsReportingTheBlock(t *testing.T) {
	f := newRestoreFixture()
	f.fail = errors.New("fixture")
	if w := f.call(http.MethodPost, true); w.Code != http.StatusInternalServerError || !f.blocked() {
		t.Fatal("failed restore hid the block", w.Code)
	}
	f.fail = nil
	f.app.directCleanupFailed = true
	if w := f.call(http.MethodPost, true); w.Code != http.StatusConflict || f.restores != 1 {
		t.Fatal("restore after unconfirmed cleanup", w.Code)
	}
}
