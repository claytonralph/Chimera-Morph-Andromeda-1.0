// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func protectedStagesFixture(events *[]string) ProtectedIPv4Stages {
	makeStage := func(name string) ProtectedIPv4Stage {
		return ProtectedIPv4Stage{
			Apply: func(context.Context) (func() error, error) {
				*events = append(*events, "apply:"+name)
				return func() error { *events = append(*events, "undo:"+name); return nil }, nil
			},
			Verify: func(context.Context) error { *events = append(*events, "verify:"+name); return nil },
		}
	}
	return ProtectedIPv4Stages{Guard: makeStage("guard"), Routes: makeStage("routes"), DNS: makeStage("DNS")}
}

func TestProtectedIPv4LifecycleOrder(t *testing.T) {
	var events []string
	cleanup, err := ConfigureProtectedIPv4(context.Background(), protectedStagesFixture(&events))
	if err != nil || cleanup == nil {
		t.Fatalf("setup: %v", err)
	}
	want := []string{"apply:guard", "verify:guard", "verify:guard", "apply:routes", "verify:routes", "verify:guard", "apply:DNS", "verify:DNS", "verify:guard", "verify:routes", "verify:DNS", "verify:guard"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("setup order: %v", events)
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Go(func() {
			if err := cleanup(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	want = append(want, "undo:DNS", "undo:routes", "undo:guard")
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("cleanup order: %v", events)
	}
}

func TestProtectedIPv4RejectsIncompleteOwnersBeforeEffects(t *testing.T) {
	var events []string
	stages := protectedStagesFixture(&events)
	stages.DNS.Verify = nil
	if cleanup, err := ConfigureProtectedIPv4(context.Background(), stages); err == nil || cleanup != nil || len(events) != 0 {
		t.Fatal(err, events)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if cleanup, err := ConfigureProtectedIPv4(ctx, protectedStagesFixture(&events)); !errors.Is(err, context.Canceled) || cleanup != nil || len(events) != 0 {
		t.Fatal(err, events)
	}
}

func TestProtectedIPv4GuardFailurePreventsRouting(t *testing.T) {
	var events []string
	stages := protectedStagesFixture(&events)
	cause := errors.New("guard not effective")
	stages.Guard.Verify = func(context.Context) error { return cause }
	cleanup, err := ConfigureProtectedIPv4(context.Background(), stages)
	if cleanup != nil || !errors.Is(err, cause) || !reflect.DeepEqual(events, []string{"apply:guard", "undo:guard"}) {
		t.Fatal(err, events)
	}
}

func TestProtectedIPv4PartialRouteFailureRetainsGuardWhenUnknown(t *testing.T) {
	var events []string
	stages := protectedStagesFixture(&events)
	cause := errors.New("route outcome unknown")
	stages.Routes.Apply = func(context.Context) (func() error, error) { return nil, cause }
	cleanup, err := ConfigureProtectedIPv4(context.Background(), stages)
	var rollback *RollbackError
	if cleanup != nil || !errors.Is(err, cause) || !errors.As(err, &rollback) || strings.Contains(strings.Join(events, ","), "undo:guard") || strings.Contains(strings.Join(events, ","), "apply:DNS") {
		t.Fatal(err, events)
	}
}

func TestProtectedIPv4PartialDNSFailureCompensatesInOrder(t *testing.T) {
	var events []string
	stages := protectedStagesFixture(&events)
	cause := errors.New("DNS apply failed")
	stages.DNS.Apply = func(context.Context) (func() error, error) {
		return func() error { events = append(events, "undo:DNS"); return nil }, cause
	}
	cleanup, err := ConfigureProtectedIPv4(context.Background(), stages)
	var rollback *RollbackError
	if cleanup != nil || !errors.Is(err, cause) || errors.As(err, &rollback) || !reflect.DeepEqual(events[len(events)-3:], []string{"undo:DNS", "undo:routes", "undo:guard"}) {
		t.Fatal(err, events)
	}
}

func TestProtectedIPv4CleanupFailureRetainsGuardAndStillRestoresRoutes(t *testing.T) {
	var events []string
	stages := protectedStagesFixture(&events)
	cause := errors.New("DNS restore failed")
	stages.DNS.Apply = func(context.Context) (func() error, error) {
		return func() error { events = append(events, "undo:DNS"); return cause }, nil
	}
	cleanup, err := ConfigureProtectedIPv4(context.Background(), stages)
	if err != nil {
		t.Fatal(err)
	}
	first := cleanup()
	if !errors.Is(first, cause) || cleanup() != first || !reflect.DeepEqual(events[len(events)-2:], []string{"undo:DNS", "undo:routes"}) || strings.Contains(strings.Join(events, ","), "undo:guard") {
		t.Fatal(first, events)
	}
}

func TestProtectedIPv4CancellationCompensates(t *testing.T) {
	var events []string
	stages := protectedStagesFixture(&events)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	apply := stages.Routes.Apply
	stages.Routes.Apply = func(ctx context.Context) (func() error, error) { undo, err := apply(ctx); cancel(); return undo, err }
	cleanup, err := ConfigureProtectedIPv4(ctx, stages)
	if cleanup != nil || !errors.Is(err, context.Canceled) || !reflect.DeepEqual(events[len(events)-2:], []string{"undo:routes", "undo:guard"}) {
		t.Fatal(err, events)
	}
}

func TestProtectedIPv4FinalReadbackFailureCompensates(t *testing.T) {
	var events []string
	stages := protectedStagesFixture(&events)
	cause := errors.New("route changed before publication")
	calls := 0
	stages.Routes.Verify = func(context.Context) error {
		calls++
		if calls == 2 {
			return cause
		}
		return nil
	}
	cleanup, err := ConfigureProtectedIPv4(context.Background(), stages)
	if cleanup != nil || !errors.Is(err, cause) || !reflect.DeepEqual(events[len(events)-3:], []string{"undo:DNS", "undo:routes", "undo:guard"}) {
		t.Fatal(err, events)
	}
}

func TestProtectedIPv4GuardLossDuringFinalNetworkReadback(t *testing.T) {
	var events []string
	stages := protectedStagesFixture(&events)
	cause := errors.New("guard disappeared during network readback")
	lost := false
	reads := 0
	stages.Guard.Verify = func(context.Context) error {
		if lost {
			return cause
		}
		return nil
	}
	stages.DNS.Verify = func(context.Context) error {
		reads++
		if reads == 2 {
			lost = true
		}
		return nil
	}
	cleanup, err := ConfigureProtectedIPv4(context.Background(), stages)
	if cleanup != nil || !errors.Is(err, cause) || !reflect.DeepEqual(events[len(events)-3:], []string{"undo:DNS", "undo:routes", "undo:guard"}) {
		t.Fatal(err, events)
	}
}
