// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"chimera.dev/chimeraapp/internal/serversetup"
)

func setupRequest(a *appServer, method, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, a.origin+"/api/server-setup", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set("Origin", a.origin)
	w := httptest.NewRecorder()
	a.authorized(a.serverSetup)(w, r)
	return w
}

func setupEnd(t *testing.T, a *appServer) serverSetupState {
	t.Helper()
	for range 500 {
		w := setupRequest(a, http.MethodGet, "")
		var s serverSetupState
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(w.Body.String(), "secret") {
			t.Fatal("the password came back")
		}
		if !s.Running {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("still running")
	return serverSetupState{}
}

func TestServerSetupFromThePage(t *testing.T) {
	a, _ := storeApp(t)
	const body = `{"host":"203.0.113.7","port":22,"user":"root","password":"secret","device":"laptop"%s}`
	first := strings.Replace(body, "%s", "", 1)
	a.setupJob.run = func(ctx context.Context, r serversetup.Request, o serversetup.Options) (serversetup.Result, error) {
		o.Say("Connecting")
		if r.Fingerprint == "" {
			return serversetup.Result{}, &serversetup.UnknownHostError{Fingerprint: "SHA256:abc"}
		}
		return serversetup.Result{Name: "My server", Profile: "[Interface]"}, nil
	}
	if w := setupRequest(a, http.MethodPost, first); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if s := setupEnd(t, a); s.Fingerprint != "SHA256:abc" || s.Result != nil || s.Error != "" {
		t.Fatalf("%+v", s)
	}
	setupRequest(a, http.MethodPost, strings.Replace(body, "%s", `,"fingerprint":"SHA256:abc"`, 1))
	if s := setupEnd(t, a); s.Result == nil || s.Result.Profile != "[Interface]" || len(s.Steps) != 1 {
		t.Fatalf("%+v", s)
	}
	if s := setupEnd(t, a); s.Result != nil {
		t.Fatal("the profile was handed out twice")
	}
	a.setupJob.run = func(context.Context, serversetup.Request, serversetup.Options) (serversetup.Result, error) {
		return serversetup.Result{}, errors.New("wrong password")
	}
	setupRequest(a, http.MethodPost, first)
	if s := setupEnd(t, a); s.Error != "wrong password" {
		t.Fatalf("%+v", s)
	}
}

func TestServerSetupRunsOnceAndCanBeCancelled(t *testing.T) {
	a, _ := storeApp(t)
	a.setupJob.run = func(ctx context.Context, _ serversetup.Request, _ serversetup.Options) (serversetup.Result, error) {
		<-ctx.Done()
		return serversetup.Result{}, ctx.Err()
	}
	const body = `{"host":"203.0.113.7","port":22,"user":"root","password":"secret","device":"laptop"}`
	if w := setupRequest(a, http.MethodPost, body); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := setupRequest(a, http.MethodPost, body); w.Code != 409 {
		t.Fatal("a second setup was started", w.Code)
	}
	setupRequest(a, http.MethodDelete, "")
	if s := setupEnd(t, a); s.Error != "cancelled" {
		t.Fatalf("%+v", s)
	}
	for _, bad := range []string{"", "{}", `{"host":"-oProxyCommand=x","port":22,"user":"root","device":"a"}`} {
		if w := setupRequest(a, http.MethodPost, bad); w.Code != 400 {
			t.Fatalf("%q gave %d", bad, w.Code)
		}
	}
}
