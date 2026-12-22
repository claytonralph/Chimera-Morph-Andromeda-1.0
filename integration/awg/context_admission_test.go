// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package awgadapter

import (
	"context"
	"errors"
	"testing"

	c "chimera.dev/contracts"
)

func TestApplicationManagerContextAdmission(t *testing.T) {
	app := NewApplicationManager(NewManager(nil))
	calls := 0
	failure := errors.New("fixture operation failed")
	app.connect = func(string, string) error { calls++; return failure }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := app.ConnectContext(ctx, "fixture", "memory"); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled admission was not refused", err)
	}
	if calls != 0 || app.owner.Snapshot().Generation != 0 || app.owner.Snapshot().HasCurrent || app.owner.Snapshot().HasObservation {
		t.Fatal("cancelled admission changed ownership")
	}
	if err := app.ConnectContext(t.Context(), "fixture", "memory"); !errors.Is(err, failure) {
		t.Fatal("admitted outcome lost", err)
	}
	previous := app.owner.Snapshot()
	if calls != 1 || previous.Generation != c.Generation(1) || !previous.HasObservation {
		t.Fatal("admitted generation not retained")
	}
	if err := app.ConnectContext(ctx, "fixture", "memory"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if calls != 1 || app.owner.Snapshot() != previous {
		t.Fatal("cancelled request replaced admitted generation")
	}
}

func TestApplicationManagerAdmittedOperationRetainsOutcome(t *testing.T) {
	app := NewApplicationManager(NewManager(nil))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failure := errors.New("fixture admitted failure")
	app.connect = func(string, string) error { cancel(); return failure }
	if err := app.ConnectContext(ctx, "fixture", "memory"); !errors.Is(err, failure) {
		t.Fatal("admitted operation outcome was replaced by cancellation", err)
	}
	if app.owner.Snapshot().Generation != 1 || !app.owner.Snapshot().HasObservation {
		t.Fatal("admitted generation was lost")
	}
}
