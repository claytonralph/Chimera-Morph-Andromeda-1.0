// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"chimera.dev/contracts"
)

type ordinaryLifecycleFixture struct {
	active                bool
	contradictCleanup     bool
	connects, disconnects int
	done                  chan struct{}
}

func (m *ordinaryLifecycleFixture) Connect(string, string) error {
	m.active = true
	m.connects++
	m.done = make(chan struct{})
	return nil
}
func (m *ordinaryLifecycleFixture) Disconnect() error {
	m.disconnects++
	if !m.contradictCleanup && m.active {
		m.active = false
		close(m.done)
	}
	return nil
}
func (m *ordinaryLifecycleFixture) Status() contracts.Status {
	if m.active {
		return contracts.Status{Active: true, ConnectionState: "authenticated", Connected: true, Carrier: contracts.CarrierStatus{Running: true, Mode: "direct"}}
	}
	return contracts.Status{ConnectionState: "disconnected"}
}

func TestOrdinaryLifecycleAuthenticatedAdmissionAndCleanup(t *testing.T) {
	m := &ordinaryLifecycleFixture{}
	a := &appServer{manager: m, origin: "http://127.0.0.1:12345", token: strings.Repeat("a", 64), backendDone: func() <-chan struct{} { return m.done }}
	call := func(handler http.HandlerFunc, body string, auth bool) int {
		r := httptest.NewRequest(http.MethodPost, a.origin+"/api/session", strings.NewReader(body))
		r.Header.Set("Origin", a.origin)
		if auth {
			r.Header.Set("Authorization", "Bearer "+a.token)
		}
		w := httptest.NewRecorder()
		a.authorized(handler)(w, r)
		return w.Code
	}
	if code := call(a.connect, `{"config":"fixture"}`, false); code != http.StatusUnauthorized || m.connects != 0 {
		t.Fatal("unauthenticated admission", code)
	}
	if code := call(a.connect, `{"config":"fixture","require_netguard":true}`, true); code != http.StatusBadRequest || m.connects != 0 {
		t.Fatal("mandatory protection downgraded", code)
	}
	if code := call(a.connect, `{"config":"fixture"}`, true); code != http.StatusOK || m.connects != 1 {
		t.Fatal("fixture admission failed", code)
	}
	if code := call(a.connect, `{"config":"fixture"}`, true); code == http.StatusOK || m.connects != 1 {
		t.Fatal("duplicate session admitted", code)
	}
	if code := call(a.disconnect, "", true); code != http.StatusOK || m.disconnects != 1 || m.active {
		t.Fatal("clean disconnect not completed", code)
	}
	if code := call(a.connect, `{"config":"fixture"}`, true); code != http.StatusOK || m.connects != 2 {
		t.Fatal("replacement after clean retirement refused", code)
	}
	m.contradictCleanup = true
	if code := call(a.disconnect, "", true); code != http.StatusInternalServerError || !a.directCleanupFailed {
		t.Fatal("contradictory cleanup accepted", code)
	}
	if code := call(a.connect, `{"config":"fixture"}`, true); code == http.StatusOK || m.connects != 2 {
		t.Fatal("replacement after uncertain cleanup", code)
	}
	// Release only fixture resources; the sticky host gate must remain.
	m.contradictCleanup = false
	if code := call(a.disconnect, "", true); code != http.StatusOK || !a.directCleanupFailed {
		t.Fatal("retry erased sticky cleanup gate", code)
	}
}
