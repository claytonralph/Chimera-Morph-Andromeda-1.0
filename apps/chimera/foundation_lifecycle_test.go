// SPDX-License-Identifier: Apache-2.0

package main

import (
	"chimera.dev/contracts"
	"context"
	"errors"
	"testing"
)

func TestFoundationProtectionStatus(t *testing.T) {
	s := contracts.Status{Active: true, Connected: true, ConnectionState: "connected", RuntimeEvidenceAvailable: true, FullTunnel: true, Carrier: contracts.CarrierStatus{Running: true}}
	g := describeApplicationStatus(s, false, false)
	if g.Readiness.Netguard == "kill_switch_active" || g.Readiness.DNS == "vpn" || g.Connected || g.ConnectionState != "protection_unconfirmed" {
		t.Fatalf("unconfirmed protection reported as healthy: %+v", g)
	}
	s.KillSwitch = true
	g = describeApplicationStatus(s, false, false)
	if !g.Connected || g.Readiness.Netguard != "kill_switch_active" {
		t.Fatalf("verified protection not reported: %+v", g)
	}
}

type foundationManager struct {
	fixtureManager
	afterConnect func()
}

func (m foundationManager) ConnectContext(ctx context.Context, config, iface string) error {
	if err := m.fixtureManager.ConnectContext(ctx, config, iface); err != nil {
		return err
	}
	if m.afterConnect != nil {
		m.afterConnect()
	}
	return nil
}

func TestFoundationCancelledDirectStartup(t *testing.T) {
	for _, withSignal := range []bool{false, true} {
		t.Run(map[bool]string{false: "no_signal_fixture", true: "live_signal"}[withSignal], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := []string{}
			m := foundationManager{fixtureManager: fixtureManager{calls: &calls}, afterConnect: cancel}
			a := &appServer{manager: m}
			if withSignal {
				done := make(chan struct{})
				a.backendDone = func() <-chan struct{} { return done }
			}
			err := a.connectManagedContext(ctx, "fixture", "tun")
			if !errors.Is(err, context.Canceled) || a.directWatchStop != nil {
				t.Fatalf("cancelled session admitted: %v", err)
			}
			requireCalls(t, &calls, "connect", "disconnect")
		})
	}
}
