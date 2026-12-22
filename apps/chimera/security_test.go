// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIndexDoesNotExposeToken(t *testing.T) {
	a := &appServer{origin: "http://127.0.0.1:12345", token: strings.Repeat("a", 64)}
	for _, host := range []string{"127.0.0.1:12345", "untrusted.example"} {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		w := httptest.NewRecorder()
		a.index(w, r)
		if host == "untrusted.example" {
			if w.Code != http.StatusForbidden {
				t.Fatalf("untrusted host: %d", w.Code)
			}
			continue
		}
		if w.Code != http.StatusOK {
			t.Fatalf("index: %d", w.Code)
		}
		if strings.Contains(w.Body.String(), a.token) {
			t.Fatal("token leaked into control page")
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing no-store")
		}
	}
}

func TestControlRejectsUnauthenticatedAndForeignOrigin(t *testing.T) {
	a := &appServer{origin: "http://127.0.0.1:12345", token: strings.Repeat("b", 64)}
	h := a.authorized(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, c := range []struct {
		host, token, origin string
		code                int
	}{
		{"127.0.0.1:12345", "", "http://127.0.0.1:12345", 401},
		{"untrusted.example", a.token, "http://untrusted.example", 403},
		{"127.0.0.1:12345", a.token, "http://untrusted.example", 403},
		{"127.0.0.1:12345", a.token, "http://127.0.0.1:12345", 204},
	} {
		r := httptest.NewRequest(http.MethodPost, "http://"+c.host+"/api/connect", nil)
		r.Header.Set("Authorization", "Bearer "+c.token)
		r.Header.Set("Origin", c.origin)
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != c.code {
			t.Fatalf("status %d, want %d", w.Code, c.code)
		}
	}
}

func TestControlRejectsAmbiguousHeaders(t *testing.T) {
	a := &appServer{origin: "http://127.0.0.1:12345", token: strings.Repeat("a", 64)}
	for _, c := range []struct {
		name         string
		auth, origin []string
		want         int
	}{
		{"valid", []string{"Bearer " + a.token}, []string{a.origin}, 204},
		{"duplicate authorization", []string{"Bearer " + a.token, "Bearer invalid"}, []string{a.origin}, 401},
		{"missing origin", []string{"Bearer " + a.token}, nil, 403},
		{"duplicate origin", []string{"Bearer " + a.token}, []string{a.origin, a.origin}, 403},
		{"origin path", []string{"Bearer " + a.token}, []string{a.origin + "/path"}, 403},
		{"origin userinfo", []string{"Bearer " + a.token}, []string{"http://user@127.0.0.1:12345"}, 403},
		{"origin query", []string{"Bearer " + a.token}, []string{a.origin + "?q=1"}, 403},
	} {
		t.Run(c.name, func(t *testing.T) {
			called := false
			h := a.authorized(func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(http.StatusNoContent) })
			r := httptest.NewRequest(http.MethodPost, a.origin+"/api/connect", nil)
			for _, v := range c.auth {
				r.Header.Add("Authorization", v)
			}
			for _, v := range c.origin {
				r.Header.Add("Origin", v)
			}
			w := httptest.NewRecorder()
			h(w, r)
			if w.Code != c.want || called != (c.want == 204) {
				t.Fatalf("got %d, handler=%v", w.Code, called)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("response may be cached")
			}
		})
	}
}
