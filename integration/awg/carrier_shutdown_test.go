// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestStage12CarrierShutdownResult(t *testing.T) {
	for _, stopErr := range []error{nil, net.ErrClosed, errors.New("close failed")} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		m := &managedCarrier{mode: "test", cancel: cancel, done: done, stop: func() error { close(done); return stopErr }}
		err := m.closeWithin(time.Second)
		if stopErr == nil || errors.Is(stopErr, net.ErrClosed) {
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, stopErr) {
			t.Fatal(err)
		}
		if ctx.Err() == nil {
			t.Fatal("not cancelled")
		}
		if again := m.closeWithin(time.Second); again != err {
			t.Fatal("result not stable", again, err)
		}
	}
}
func TestStage12CarrierShutdownTimeout(t *testing.T) {
	for _, stopBlocked := range []bool{false, true} {
		_, cancel := context.WithCancel(context.Background())
		release := make(chan struct{})
		done := make(chan struct{})
		m := &managedCarrier{mode: "test", cancel: cancel, done: done, stop: func() error {
			if stopBlocked {
				<-release
			}
			return nil
		}}
		err := m.closeWithin(20 * time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "termination unverified") {
			t.Fatal(err)
		}
		manager := NewManager(nil)
		manager.recordCleanupFailure(err)
		if manager.Connect("invalid", "") == nil || manager.Status().ConnectionState != "cleanup_failed" {
			t.Fatal("unverified shutdown allowed reconnect")
		}
		close(release)
		close(done)
		if err := m.closeWithin(time.Second); err != nil {
			t.Fatal(err)
		}
	}
}
