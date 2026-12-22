// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"context"
	"testing"
)

// Historical fixtures exercise the same context-bearing interface used by the
// application. They never construct or operate native resources.
func (m *shutdownManager) ConnectContext(ctx context.Context, config, iface string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.Connect(config, iface)
}

func (m *failedAdmissionManager) ConnectContext(ctx context.Context, config, iface string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.Connect(config, iface)
}

func (m fixtureManager) ConnectContext(ctx context.Context, config, iface string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.Connect(config, iface)
}

func (m *ordinaryLifecycleFixture) ConnectContext(ctx context.Context, config, iface string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.Connect(config, iface)
}

// Retain the convenience used by historical fixtures, not a second runtime
// path that can discard the production application's admission context.
func (a *appServer) connectManaged(config, iface string) error {
	return a.connectManagedContext(context.Background(), config, iface)
}

type applicationAdmissionFixture struct {
	ordinaryLifecycleFixture
	admitted context.Context
	profile  string
	iface    string
}

func (m *applicationAdmissionFixture) ConnectContext(ctx context.Context, config, iface string) error {
	m.admitted, m.profile, m.iface = ctx, config, iface
	return m.ordinaryLifecycleFixture.ConnectContext(ctx, config, iface)
}

func TestOrdinaryLifecycleContextAdmission(t *testing.T) {
	m := &applicationAdmissionFixture{}
	a := &appServer{manager: m, backendDone: func() <-chan struct{} { return m.done }}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	result := a.startConnection(ctx, connectionRequest{Config: "fixture", Interface: "memory"})
	if result.code != 0 || !m.active || m.admitted != ctx || m.profile != "fixture" || m.iface != "memory" {
		t.Fatal("application did not carry its admission context into the backend")
	}
	a.lifecycleMu.Lock()
	err := a.disconnectManaged()
	a.lifecycleMu.Unlock()
	if err != nil || m.active || m.disconnects != 1 {
		t.Fatal("fixture retirement failed", err)
	}
}
