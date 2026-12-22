// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBatch53ConnectionRequestRejectsStalledInput(t *testing.T) {
	r := &stalledReader{remaining: 101, text: `{"config":"fixture"}`}
	m := &shutdownManager{}
	a := &appServer{manager: m}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/connect", io.NopCloser(r))
	a.connect(w, req)
	if w.Code != http.StatusBadRequest || m.connects != 0 {
		t.Fatal("stalled input reached connection owner", w.Code, m.connects)
	}
}
