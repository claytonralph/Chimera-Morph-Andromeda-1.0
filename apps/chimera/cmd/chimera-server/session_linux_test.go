// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"chimera.dev/contracts"
)

type fixtureBackend struct {
	calls         *[]string
	done          chan struct{}
	connectErr    error
	disconnectErr error
	status        contracts.Status
}

func (f *fixtureBackend) Connect(string, string) error {
	*f.calls = append(*f.calls, "connect")
	return f.connectErr
}
func (f *fixtureBackend) Disconnect() error {
	*f.calls = append(*f.calls, "disconnect")
	return f.disconnectErr
}
func (f *fixtureBackend) Wait() <-chan struct{}    { return f.done }
func (f *fixtureBackend) Status() contracts.Status { return f.status }

func TestServerSessionLifecycle(t *testing.T) {
	e := errors.New("fixture")
	for _, tc := range []struct {
		name     string
		setup    func(b *fixtureBackend, cancel func())
		onActive func(b *fixtureBackend, cancel func())
		want     []string
		fail     bool
		exit     int
	}{
		{name: "normal", onActive: func(_ *fixtureBackend, cancel func()) { cancel() }, want: []string{"connect", "active", "final", "disconnect"}},
		{name: "connect", setup: func(b *fixtureBackend, _ func()) { b.connectErr = e }, want: []string{"connect"}, fail: true, exit: 1},
		{name: "backend-exit", onActive: func(b *fixtureBackend, _ func()) { close(b.done) }, want: []string{"connect", "active", "final", "disconnect"}, fail: true, exit: 1},
		{name: "cleanup", setup: func(b *fixtureBackend, _ func()) { b.disconnectErr = e }, onActive: func(_ *fixtureBackend, cancel func()) { cancel() }, want: []string{"connect", "active", "final", "disconnect"}, fail: true, exit: exitCleanupUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			b := &fixtureBackend{calls: &calls, done: make(chan struct{})}
			if tc.setup != nil {
				tc.setup(b, cancel)
			}
			err := runServerSession(ctx, b, "profile", "chimera0", time.Second, func() {
				calls = append(calls, "active")
				if tc.onActive != nil {
					tc.onActive(b, cancel)
				}
			}, func() { calls = append(calls, "final") })
			if (err != nil) != tc.fail || !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("err=%v calls=%v want %v", err, calls, tc.want)
			}
			if got := serverExitCode(err, false); got != tc.exit {
				t.Fatalf("exit code %d, want %d (%v)", got, tc.exit, err)
			}
		})
	}
}

func TestServerSessionRefusesCancelledStart(t *testing.T) {
	var calls []string
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b := &fixtureBackend{calls: &calls, done: make(chan struct{})}
	if err := runServerSession(ctx, b, "profile", "chimera0", time.Second, nil, nil); err == nil || len(calls) != 0 {
		t.Fatalf("cancelled start admitted a session: %v %v", err, calls)
	}
}
