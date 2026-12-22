// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	"testing"
	"time"

	c "chimera.dev/contracts"
)

func TestApplicationManagerErrorAndCleanupPreservation(t *testing.T) {
	m := NewManager(nil)
	app := NewApplicationManager(m)
	retry := errors.New("invalid profile")
	app.connect = func(_, _ string) error { return retry }
	if err := app.Connect("", ""); !errors.Is(err, retry) {
		t.Fatal(err)
	}
	failure := errors.New("rollback unverified")
	app.connect = func(_, _ string) error { return m.recordCleanupFailure(failure) }
	if err := app.Connect("", ""); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	for _, err := range []error{app.Disconnect(), app.Connect("", ""), app.Disconnect()} {
		if !errors.Is(err, failure) {
			t.Fatal("lost sticky failure", err)
		}
	}
}

func TestApplicationManagerContractLifecycle(t *testing.T) {
	a, b := contractKeys(t)
	cfg := contractConfig(t, a, b, 1, 2, labUDPPort(t), "")
	m := NewManager(nil)
	app := NewApplicationManager(m)
	app.connect = func(_, _ string) error {
		_, core, dev := labDevice(t, cfg)
		m.dev, m.core, m.iface, m.startedAt = dev, core, "memory", time.Now()
		m.cleanup = func() error { return nil }
		return nil
	}
	for i := 1; i <= 2; i++ {
		if err := app.Connect("private profile", "memory"); err != nil {
			t.Fatal(err)
		}
		if app.owner.Snapshot().Generation != c.Generation(i) {
			t.Fatal("generation or retained profile")
		}
		if err := app.Connect("duplicate", "memory"); err == nil {
			t.Fatal("duplicate accepted")
		}
		h, e := applicationHealth(t, app)
		if e != nil || h.State == c.StateDisconnected {
			t.Fatal(h, e)
		}
		if err := app.Disconnect(); err != nil {
			t.Fatal(err)
		}
		if app.Status().Active || app.owner.Snapshot().HasCurrent {
			t.Fatal("session not closed")
		}
	}
}
