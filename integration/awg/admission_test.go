// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package awgadapter

import (
	"errors"
	"testing"
	"time"

	c "chimera.dev/contracts"
)

func TestBatch53AdmissionRequiresLiveDevice(t *testing.T) {
	for _, mode := range []string{"missing", "ended"} {
		t.Run(mode, func(t *testing.T) {
			m := NewManager(nil)
			app := NewApplicationManager(m)
			app.connect = func(_, _ string) error {
				if mode == "ended" {
					a, b := contractKeys(t)
					_, core, dev := labDevice(t, contractConfig(t, a, b, 1, 2, labUDPPort(t), ""))
					m.dev, m.core, m.iface, m.startedAt = dev, core, "memory", time.Now()
					m.cleanup = func() error { return nil }
					dev.Close()
				}
				return nil
			}
			defer app.Disconnect()
			if err := app.ConnectContext(t.Context(), "fixture", "memory"); err == nil {
				t.Fatal("successful admission without live device")
			}
			if app.owner.Snapshot().Active || app.Status().Active {
				t.Fatal("failed startup left active owner")
			}
			health, err := applicationHealth(t, app)
			if err != nil || health.State != c.StateFailed {
				t.Fatal(health, err)
			}
		})
	}
}

func TestBatch53FailedDirectAdmissionRetiresNewDevice(t *testing.T) {
	for _, failCleanup := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean", true: "uncertain"}[failCleanup], func(t *testing.T) {
			m := NewManager(nil)
			app := NewApplicationManager(m)
			primary := errors.New("fixture startup failure")
			rollback := errors.New("fixture rollback failure")
			restores := 0
			a, b := contractKeys(t)
			var port *loopbackPacketDevice
			app.connect = func(_, _ string) error {
				base, core, dev := labDevice(t, contractConfig(t, a, b, 1, 2, labUDPPort(t), ""))
				port = base
				m.dev, m.core, m.iface, m.startedAt = dev, core, "memory", time.Now()
				m.cleanup = func() error {
					restores++
					if failCleanup {
						return rollback
					}
					return nil
				}
				return primary
			}
			t.Cleanup(func() { _ = app.Disconnect() })
			err := app.ConnectContext(t.Context(), "fixture", "memory")
			if !errors.Is(err, primary) || (failCleanup && !errors.Is(err, rollback)) {
				t.Fatal("admission outcome lost", err)
			}
			if app.Status().Active || restores != 1 {
				t.Fatal("partial admission leaked owner", restores)
			}
			select {
			case <-port.done:
			default:
				t.Fatal("packet endpoint remains open")
			}
			if !app.Status().CleanupUnconfirmed() {
				t.Fatal("historical uncertainty lost")
			}
			if err = app.Connect("fixture", "memory"); err == nil || restores != 1 {
				t.Fatal("replacement after uncertainty", err)
			}
			if err = app.Disconnect(); err == nil || restores != 1 {
				t.Fatal("cleanup evidence lost or cleanup repeated", err)
			}
		})
	}
}
