// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDesktopHostOwnsAuthenticatedQuit(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	m := &shutdownManager{}
	a := &appServer{manager: m, origin: "http://" + l.Addr().String(), token: strings.Repeat("a", 64), shutdownDone: make(chan error, 1)}
	a.server = &http.Server{Handler: a.authorized(a.quit)}
	signals := make(chan os.Signal, 1)
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- a.serveDesktopHost(l, signals, func() { close(ready) }, func(error) {}) }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("local host did not become ready")
	}
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest(http.MethodPost, a.origin+"/api/quit", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", a.origin)
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal("authenticated quit refused", resp.StatusCode)
	}
	select {
	case err := <-done:
		if err != nil || m.disconnects != 1 || !a.closing {
			t.Fatal("host did not confirm resource cleanup", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("host workers did not join")
	}
	// The host has joined its signal consumer. A later signal cannot cause
	// a second cleanup attempt or keep the process owner alive.
	signals <- os.Interrupt
	if len(signals) != 1 {
		t.Fatal("retired signal consumer remains active")
	}
}

func TestDesktopHostJoinsOnUnexpectedListenerFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		m := &shutdownManager{}
		if fail {
			m.err = errors.New("fixture cleanup failure")
		}
		a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
		signals := make(chan os.Signal, 1)
		failure := errors.New("fixture listener failure")
		err := a.serveDesktopHost(failedListener{failure}, signals, nil, func(error) {})
		if !errors.Is(err, failure) || m.disconnects != 1 || a.directCleanupFailed != fail {
			t.Fatal("host lost listener or resource cleanup outcome", err)
		}
		if fail && !errors.Is(err, m.err) {
			t.Fatal("cleanup uncertainty lost", err)
		}
		signals <- os.Interrupt
		if len(signals) != 1 {
			t.Fatal("retired signal consumer remains active")
		}
	}
}

func TestDesktopHostCancelledSignalWorkerDoesNotAct(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := &shutdownManager{}
	a := &appServer{manager: m, server: &http.Server{}, shutdownDone: make(chan error, 1)}
	signals := make(chan os.Signal, 1)
	signals <- os.Interrupt
	a.handleShutdownSignals(ctx, signals, func(error) {})
	if m.disconnects != 0 || a.closing {
		t.Fatal("retired signal worker attempted cleanup")
	}
}
