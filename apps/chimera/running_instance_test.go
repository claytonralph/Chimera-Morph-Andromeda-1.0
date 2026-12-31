// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"
)

func TestASecondStartFindsTheRunningApp(t *testing.T) {
	a, _ := storeApp(t)
	if a.findRunning() != "" {
		t.Fatal("found an app that never ran")
	}
	a.autostartState = func() bool { return false }
	mux := http.NewServeMux()
	mux.HandleFunc("/api/settings", a.authorized(a.settings))
	server := httptest.NewServer(mux)
	defer server.Close()
	a.origin = server.URL
	address := a.origin + "#" + a.token
	retire := a.announceRunning(address)
	if got := a.findRunning(); got != address {
		t.Fatalf("found %q", got)
	}
	retire()
	if _, err := os.Stat(a.runningPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the file stayed behind", err)
	}
	// What a crash leaves behind, or a file that points elsewhere, is no running app.
	for _, bad := range []string{a.origin + "#" + "wrong", "http://127.0.0.1:1#" + a.token, "http://example.com#" + a.token, a.origin, "nonsense"} {
		a.announceRunning(bad)
		if got := a.findRunning(); got != "" {
			t.Fatalf("%q was taken for a running app", got)
		}
	}
	// A newer app's file is not removed by an older one.
	old := a.announceRunning("http://127.0.0.1:1#old")
	a.announceRunning(address)
	old()
	if a.findRunning() != address {
		t.Fatal("removed the file of another app")
	}
}

func TestConnectAtStart(t *testing.T) {
	old := startRetry
	startRetry = time.Millisecond
	defer func() { startRetry = old }()
	a, path := storeApp(t)
	calls := []string{}
	a.manager, a.logs = fixtureManager{calls: &calls}, NewLogStore(50)
	a.connectAtStart(context.Background())
	if len(calls) != 0 {
		t.Fatal("connected although it is switched off")
	}
	if err := a.saveSettings(appSettings{Hiding: "off", AutoConnect: true}); err != nil {
		t.Fatal(err)
	}
	a.connectAtStart(context.Background())
	if len(calls) != 0 {
		t.Fatal("connected without a server")
	}
	body := `{"version":1,"profiles":[{"name":"Home","config":"x"}],"selected":0}`
	if w := storeRequest(a, http.MethodPut, body, true); w.Code != 200 {
		t.Fatal(w.Code, path)
	}
	a.manager = fixtureManager{calls: &calls, connectErr: errors.New("no network yet")}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	a.connectAtStart(ctx)
	if n := len(slices.DeleteFunc(slices.Clone(calls), func(c string) bool { return c != "connect" })); n < 2 {
		t.Fatal("did not try again", calls)
	}
}

func TestOffEndsConnectAtStart(t *testing.T) {
	a, _ := storeApp(t) // the next try would come after 5 seconds
	calls := []string{}
	a.logs = NewLogStore(50)
	a.manager = fixtureManager{calls: &calls, connectErr: errors.New("no network yet")}
	if err := a.saveSettings(appSettings{Hiding: "off", AutoConnect: true}); err != nil {
		t.Fatal(err)
	}
	if w := storeRequest(a, http.MethodPut, `{"version":1,"profiles":[{"name":"Home","config":"x"}],"selected":0}`, true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	ended := make(chan struct{})
	go func() { a.connectAtStart(context.Background()); close(ended) }()
	time.Sleep(200 * time.Millisecond)
	a.stopConnection()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("OFF did not end it")
	}
}
