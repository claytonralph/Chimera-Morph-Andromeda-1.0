// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"chimera.dev/contracts"
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestServiceReadinessNotification(t *testing.T) {
	if err := notifyServiceReady(""); err != nil {
		t.Fatal(err)
	}
	if err := notifyServiceReady("relative"); err == nil {
		t.Fatal("invalid address accepted")
	}
	socket := filepath.Join(t.TempDir(), "notify")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := notifyServiceReady(socket); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 256)
	n, _, err := c.ReadFromUnix(b)
	if err != nil || string(b[:n]) != "READY=1\nSTATUS=VPN interface started; peer traffic not confirmed" {
		t.Fatalf("notification missing: %v", err)
	}
	if err := notifyServiceReady(socket + ".missing"); err == nil {
		t.Fatal("missing supervisor accepted")
	}
}

func TestServiceStoppingNotification(t *testing.T) {
	if err := notifyServiceStopping(""); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "notify")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := notifyServiceStopping(socket); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 256)
	n, _, err := c.ReadFromUnix(b)
	if err != nil || string(b[:n]) != "STOPPING=1\nSTATUS=Session teardown in progress; resource cleanup not yet confirmed" {
		t.Fatalf("stopping notification mismatch: %q, %v", b[:n], err)
	}
	for _, invalid := range []string{"relative", "@", "/", socket + ".missing"} {
		if err := notifyServiceStopping(invalid); err == nil {
			t.Errorf("invalid supervisor address accepted: %q", invalid)
		}
	}
}

func TestServerOwnerReadback(t *testing.T) {
	for _, tc := range []struct {
		name                                  string
		state                                 contracts.Status
		endDuringRead, cancelDuringRead, good bool
	}{
		{name: "active", state: contracts.Status{Active: true, ConnectionState: "awaiting_handshake"}, good: true},
		{name: "connecting", state: contracts.Status{Active: true, ConnectionState: "carrier_connecting"}, good: true},
		{name: "inactive"},
		{name: "unavailable", state: contracts.Status{Active: true, ConnectionState: "status_unavailable"}},
		{name: "receive recovery failed", state: contracts.Status{Active: true, ConnectionState: "receive_recovery_failed"}},
		{name: "stopped", state: contracts.Status{Active: true, Carrier: contracts.CarrierStatus{StoppedUnexpectedly: true}}},
		{name: "ended during readback", state: contracts.Status{Active: true}, endDuringRead: true},
		{name: "cancelled during readback", state: contracts.Status{Active: true}, cancelDuringRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			b := &readyReadbackBackend{state: tc.state, done: make(chan struct{})}
			b.read = func() {
				if tc.endDuringRead {
					close(b.done)
				}
				if tc.cancelDuringRead {
					cancel()
				}
			}
			if err := confirmServerOwner(ctx, b); (err == nil) != tc.good {
				t.Fatal(err)
			}
		})
	}
}

type readyReadbackBackend struct {
	state contracts.Status
	done  chan struct{}
	read  func()
}

func (b *readyReadbackBackend) ConnectContext(context.Context, string, string) error {
	return errors.New("unexpected connect")
}
func (b *readyReadbackBackend) Disconnect() error        { return errors.New("unexpected disconnect") }
func (b *readyReadbackBackend) Wait() <-chan struct{}    { return b.done }
func (b *readyReadbackBackend) Status() contracts.Status { b.read(); return b.state }

func TestAuxiliaryReadbackFailureSuppressesReadyNotice(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "notify")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failure := errors.New("fixture readiness lost")
	a := serverAuxiliaries{confirmReady: func() error { return failure }}
	if err := a.start(ctx, cancel, func(context.Context) {}, socket, nil, nil, nil); !errors.Is(err, failure) || a.ready {
		t.Fatal("unconfirmed readiness", err)
	}
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.ReadFromUnix(make([]byte, 256)); err == nil {
		t.Fatal("unexpected readiness notification")
	}
}
