// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServerAuxiliaryOwnsAdmittedConnections(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "notify")
	supervisor, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer supervisor.Close()
	readNotice := func(prefix string) {
		t.Helper()
		if err := supervisor.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 256)
		n, _, err := supervisor.ReadFromUnix(b)
		if err != nil || !strings.HasPrefix(string(b[:n]), prefix) {
			t.Fatal("incorrect supervisor lifecycle notification", err)
		}
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var owner serverAuxiliaries
	var stats enduranceProbeStats
	if err := owner.start(ctx, cancel, func(context.Context) {}, socket,
		func() (net.Listener, error) { return l, nil },
		func(l net.Listener) error { return serveEndurancePeerStats(l, onlyLoopback, &stats, nil) },
		func() {}); err != nil {
		t.Fatal(err)
	}
	defer owner.stop()
	readNotice("READY=1\n")
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline := time.Now().Add(time.Second)
	for stats.accepted.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if stats.accepted.Load() != 1 {
		t.Fatal("fixture connection not admitted")
	}
	done := make(chan error, 1)
	go func() { done <- owner.stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(1500 * time.Millisecond):
		c.Close()
		<-done
		t.Fatal("admitted connection delayed auxiliary shutdown")
	}
	readNotice("STOPPING=1\n")
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("admitted connection survived shutdown")
	}
	if owner.ready || stats.failed.Load() != 1 || ctx.Err() != nil {
		t.Fatal("intentional shutdown misrepresented")
	}
	if err := owner.stop(); err != nil {
		t.Fatal("repeated stop changed outcome", err)
	}
}

func TestServerAuxiliaryPartialStartupDrainsObserver(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var owner serverAuxiliaries
	failure := errors.New("fixture acquisition failure")
	if err := owner.start(ctx, cancel, func(context.Context) {}, "",
		func() (net.Listener, error) { return nil, failure },
		func(net.Listener) error { t.Error("unexpected probe admission"); return nil },
		func() {}); !errors.Is(err, failure) {
		t.Fatal("startup failure lost", err)
	}
	if owner.ready || owner.stopDiagnostics == nil {
		t.Fatal("partial startup ownership lost")
	}
	if err := owner.stop(); err != nil {
		t.Fatal(err)
	}
}

func TestServerAuxiliaryUnexpectedProbeExitPreserved(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var owner serverAuxiliaries
	failure := errors.New("fixture probe failure")
	if err := owner.start(ctx, cancel, func(context.Context) {}, "",
		func() (net.Listener, error) { return l, nil },
		func(net.Listener) error { return failure },
		func() {}); err != nil {
		t.Fatal(err)
	}
	defer owner.stop()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("owner did not observe auxiliary failure")
	}
	if err := owner.stop(); !errors.Is(err, failure) {
		t.Fatal("auxiliary failure lost", err)
	}
	if code := serverExitCode(owner.stop(), false); code != 1 {
		t.Fatal("auxiliary failure treated as successful exit")
	}
	if code := serverExitCode(owner.stop(), true); code != exitCleanupUnconfirmed {
		t.Fatal("native cleanup gate lost")
	}
}
