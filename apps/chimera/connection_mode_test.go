// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRC10OrdinaryConnectDoesNotRequireRecorderStorage(t *testing.T) {
	m := &shutdownManager{}
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	e := newEnduranceRecorder(m.Status, blocked)
	a := &appServer{manager: m, endurance: e, logs: NewLogStore(10)}
	w := httptest.NewRecorder()
	a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"some config"}`)))
	if w.Code != http.StatusOK || m.connects != 1 || m.disconnects != 0 || e.snapshot().Running || e.snapshot().Directory != "" {
		t.Fatalf("ordinary connection: status=%d connects=%d disconnects=%d", w.Code, m.connects, m.disconnects)
	}
	w = httptest.NewRecorder()
	a.disconnect(w, httptest.NewRequest(http.MethodPost, "/api/disconnect", nil))
	if w.Code != http.StatusOK || m.disconnects != 1 {
		t.Fatalf("disconnect: %d / %d", w.Code, m.disconnects)
	}
}

func TestRC10RequestedRecordingFailureStillCleansUp(t *testing.T) {
	m := &shutdownManager{}
	blocked := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocked, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	a := &appServer{manager: m, endurance: newEnduranceRecorder(m.Status, blocked), logs: NewLogStore(10)}
	w := httptest.NewRecorder()
	a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"some config","record_endurance":true}`)))
	if w.Code != http.StatusInternalServerError || m.connects != 1 || m.disconnects != 1 {
		t.Fatalf("requested recording failure: %d / %d / %d", w.Code, m.connects, m.disconnects)
	}
}

func TestRC10RequestedRecordingAvailable(t *testing.T) {
	m := &shutdownManager{}
	e := newEnduranceRecorder(m.Status, t.TempDir())
	defer e.stop()
	a := &appServer{manager: m, endurance: e, logs: NewLogStore(10)}
	w := httptest.NewRecorder()
	a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"some config","record_endurance":true}`)))
	if w.Code != http.StatusOK || m.connects != 1 || !e.snapshot().Running {
		t.Fatalf("requested recording: %d / %d", w.Code, m.connects)
	}
	w = httptest.NewRecorder()
	a.disconnect(w, httptest.NewRequest(http.MethodPost, "/api/disconnect", nil))
	if w.Code != http.StatusOK || m.disconnects != 1 || e.snapshot().Running {
		t.Fatal("requested recorder did not stop")
	}
}

func TestRC10RequestedRecordingUnavailableBeforeConnect(t *testing.T) {
	m := &shutdownManager{}
	a := &appServer{manager: m}
	w := httptest.NewRecorder()
	a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"some config","record_endurance":true}`)))
	if w.Code != http.StatusServiceUnavailable || m.connects != 0 {
		t.Fatal("missing recorder accepted")
	}
}
