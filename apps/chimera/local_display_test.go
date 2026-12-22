// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"chimera.dev/contracts"
)

func TestLocalDisplayMessageBoundary(t *testing.T) {
	secret := "synthetic-private-fixture-123"
	for _, input := range []string{
		"configuration failed: PrivateKey = " + secret,
		"private_key=" + secret,
		"\"PresharedKey\":\"" + secret + "\"",
		"header_protection_key = " + secret,
		"Authorization: Bearer " + secret,
		"access-token: " + secret,
		"-----BEGIN EC PRIVATE KEY-----\n" + secret + "\n-----END EC PRIVATE KEY-----",
		"PrivateKey:\n" + secret,
		strings.Repeat("x", maxLocalDisplayMessage) + secret,
	} {
		got := localDisplayMessage(input)
		if strings.Contains(got, secret) || got == input {
			t.Fatal("sensitive local message admitted")
		}
	}
	for _, input := range []string{"route removal failed", "invalid private key", "peer handshake unavailable", "public_key=fixture", "résumé"} {
		if got := localDisplayMessage(input); got != input {
			t.Fatal("ordinary error changed", got)
		}
	}
	if got := localDisplayMessage("line1\nline2\x1b\u202e"); got != "line1 line2  " {
		t.Fatal("control characters retained", got)
	}
	if got := localDisplayMessage(string([]byte{0xff})); got != "[invalid local message omitted]" {
		t.Fatal("invalid UTF8 admitted")
	}
}

func TestLocalDisplayBoundaryAtApplicationSurfaces(t *testing.T) {
	const secret = "synthetic-private-fixture-123"
	raw := "PrivateKey = " + secret
	store := NewLogStore(100)
	store.Add("ERROR\n[INFO]", raw)
	lines := store.Snapshot()
	if len(lines) != 1 || strings.Contains(lines[0], secret) || !strings.Contains(lines[0], "[UNKNOWN]") {
		t.Fatal("unsafe local log record")
	}
	s := contracts.Status{LastError: raw}
	s.Carrier.LastError = raw
	projected := describeApplicationStatus(s, false, false)
	if strings.Contains(projected.LastError, secret) || strings.Contains(projected.Carrier.LastError, secret) {
		t.Fatal("private credential projected in status")
	}
	if s.LastError != raw || s.Carrier.LastError != raw {
		t.Fatal("backend evidence mutated")
	}
	w := httptest.NewRecorder()
	lifecycleError(http.StatusBadRequest, raw).write(w)
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), secret) {
		t.Fatal("unsafe lifecycle error response")
	}
	w = httptest.NewRecorder()
	lifecycleError(http.StatusConflict, "ordinary error").write(w)
	if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != "ordinary error" {
		t.Fatal("ordinary error delivery changed")
	}
}
