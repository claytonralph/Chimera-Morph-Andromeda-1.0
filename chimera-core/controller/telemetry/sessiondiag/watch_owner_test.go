// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package sessiondiag

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestStartWatchValidatesBeforeStarting(t *testing.T) {
	for _, tc := range []struct {
		ctx               context.Context
		interval, timeout time.Duration
		observe           func(context.Context)
	}{
		{nil, time.Second, time.Second, func(context.Context) {}},
		{context.Background(), 0, time.Second, func(context.Context) {}},
		{context.Background(), time.Second, 0, func(context.Context) {}},
		{context.Background(), time.Second, time.Second, nil},
	} {
		stop, err := StartWatch(tc.ctx, tc.interval, tc.timeout, tc.observe)
		if stop != nil || !errors.Is(err, ErrEvidence) {
			t.Fatal("invalid worker parameters accepted", err)
		}
	}
}

func TestStartWatchConcurrentStopJoinsObservation(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop, err := StartWatch(ctx, time.Hour, time.Hour, func(context.Context) {
		calls.Add(1)
		close(entered)
		<-release
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("observation not started")
	}
	cancel()
	done := make(chan error, 2)
	go func() { done <- stop() }()
	go func() { done <- stop() }()
	select {
	case <-done:
		close(release)
		t.Fatal("stop returned before admitted observation finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("stop did not join observer")
		}
	}
	if err := stop(); err != nil || calls.Load() != 1 {
		t.Fatal("repeated stop changed observation ownership", err)
	}
}

func TestStartWatchCancelledParentDoesNotObserve(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var calls atomic.Int32
	stop, err := StartWatch(ctx, time.Second, time.Second, func(context.Context) { calls.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil || calls.Load() != 0 {
		t.Fatal("cancelled parent admitted observation", err)
	}
}
