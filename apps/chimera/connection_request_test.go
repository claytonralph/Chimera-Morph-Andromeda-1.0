// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOrdinaryLifecycleClosedRequestSchema(t *testing.T) {
	valid := `{"config":"fixture","interface":"tun","require_continuous_pq":true,"require_full_tunnel":true,"require_netguard":true,"require_dns_protection":true,"record_endurance":true}`
	r, err := readConnectionRequest(strings.NewReader(valid))
	if err != nil || r.Config != "fixture" || r.Interface != "tun" ||
		!r.RequireContinuousPQ || !r.RequireFullTunnel || !r.RequireNetguard ||
		!r.RequireDNSProtection || !r.RecordEndurance {
		t.Fatal("valid request fields not preserved")
	}
	for _, body := range []string{
		`null`, `[]`, `{}`,
		`{"config":null}`, `{"config":{}}`, `{"config":"fixture","interface":null}`,
		`{"config":"fixture","record_endurance":1}`,
		`{"config":"fixture","require_netguard":null}`,
		`{"config":"fixture","require_continuous_pq":"false"}`,
		`{"config":"fixture","require_full_tunnel":[]}`,
		`{"config":"fixture","require_dns_protection":{}}`,
		`{"config":"fixture","require_netguard":true,"require_netguard":false}`,
		`{"config":"fixture","require_continuous_pq":true,"REQUIRE_CONTINUOUS_PQ":false}`,
		`{"config":"fixture","config":"other"}`,
		`{"Config":"fixture"}`,
		`{"config":"fixture","other":false}`,
		`{"config":"fixture"} {}`,
		`{"config":"fixture"`,
	} {
		got, err := readConnectionRequest(strings.NewReader(body))
		if err == nil || got != (connectionRequest{}) {
			t.Fatal("invalid request produced a usable configuration")
		}
		m := &shutdownManager{}
		a := &appServer{manager: m}
		w := httptest.NewRecorder()
		a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest || m.connects != 0 {
			t.Fatal("invalid request reached session owner")
		}
	}
}

func TestOrdinaryLifecycleValidProtectionRequirementsRejectedBeforeAdmission(t *testing.T) {
	for _, field := range []string{"require_continuous_pq", "require_full_tunnel", "require_netguard", "require_dns_protection"} {
		m := &shutdownManager{}
		a := &appServer{manager: m}
		w := httptest.NewRecorder()
		a.connect(w, httptest.NewRequest(http.MethodPost, "/api/connect", strings.NewReader(`{"config":"fixture","`+field+`":true}`)))
		if w.Code != http.StatusBadRequest || m.connects != 0 {
			t.Fatal("required protection not enforced", field)
		}
	}
}

func TestConnectionRequestPreservesUTF8(t *testing.T) {
	for _, body := range []string{
		"{\"config\":\"# \xff\"}",
		"{\"config\":\"fixture\",\"interface\":\"tun\xff\"}",
	} {
		got, err := readConnectionRequest(strings.NewReader(body))
		if err == nil || got != (connectionRequest{}) {
			t.Error("malformed UTF-8 accepted")
		}
	}
	got, err := readConnectionRequest(strings.NewReader(`{"config":"# café 日本語 �"}`))
	if err != nil || got.Config != "# café 日本語 �" {
		t.Fatal("valid Unicode changed", err)
	}
}

func TestConnectionRequestByteLimit(t *testing.T) {
	const prefix = `{"config":"`
	const suffix = `"}`
	body := prefix + strings.Repeat("a", maxConnectionRequestBytes-len(prefix)-len(suffix)) + suffix
	if _, err := readConnectionRequest(strings.NewReader(body)); err != nil {
		t.Fatal("exact request limit rejected", err)
	}
	if got, err := readConnectionRequest(strings.NewReader(body + " ")); err == nil || got != (connectionRequest{}) {
		t.Fatal("oversized request accepted")
	}
}

func TestConnectionRequestUnicodeEscapes(t *testing.T) {
	for _, body := range []string{`{"config":"\ud800"}`, `{"config":"\udc00"}`, `{"config":"fixture","interface":"\ud800x"}`} {
		if got, err := readConnectionRequest(strings.NewReader(body)); err == nil || got != (connectionRequest{}) {
			t.Errorf("invalid Unicode escape accepted: %s", body)
		}
	}
	for _, tc := range []struct{ body, want string }{
		{`{"config":"\ud83d\ude00"}`, "😀"},
		{`{"config":"\ufffd"}`, "�"},
		{`{"config":"\\ud800"}`, `\ud800`},
	} {
		if got, err := readConnectionRequest(strings.NewReader(tc.body)); err != nil || got.Config != tc.want {
			t.Errorf("valid string changed: %q, %v", got.Config, err)
		}
	}
}
