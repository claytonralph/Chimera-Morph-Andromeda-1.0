// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package main

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func (f *fixtureBackend) ConnectContext(ctx context.Context, config, iface string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.Connect(config, iface)
}

type serverAdmissionFixture struct {
	fixtureBackend
	admitted context.Context
	profile  string
	iface    string
}

func (f *serverAdmissionFixture) ConnectContext(ctx context.Context, config, iface string) error {
	f.admitted, f.profile, f.iface = ctx, config, iface
	return f.fixtureBackend.ConnectContext(ctx, config, iface)
}

func TestServerRuntimeOrderingAdmissionContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls []string
	b := &serverAdmissionFixture{fixtureBackend: fixtureBackend{calls: &calls, done: make(chan struct{})}}

	err := runServerSession(ctx, b, "fixture", "memory", time.Second, func() {
		calls = append(calls, "active")
		if b.admitted != ctx || b.profile != "fixture" || b.iface != "memory" {
			t.Error("server did not carry its admission context into the backend")
		}
		cancel()
	}, func() { calls = append(calls, "final") })
	if err != nil || !reflect.DeepEqual(calls, []string{"connect", "active", "final", "disconnect"}) {
		t.Fatal("ordinary server lifecycle failed", err, calls)
	}
}
