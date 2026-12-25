// SPDX-License-Identifier: Apache-2.0

package winstartup

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestV11202MonitorDetectsLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	ch := Monitor(ctx, time.Millisecond, func() error {
		if calls.Add(1) >= 2 {
			return errors.New("firewall policy removed")
		}
		return nil
	})
	select {
	case err := <-ch:
		if err == nil || err.Error() != "firewall policy removed" {
			t.Fatalf("unexpected result: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("monitor failed to report policy loss")
	}
}

func TestV11202MonitorStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := Monitor(ctx, time.Millisecond, func() error { return nil })
	cancel()
	select {
	case err := <-ch:
		t.Fatalf("unexpected error: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
}
func TestV11202MonitorRefusesInvalid(t *testing.T) {
	ch := Monitor(context.Background(), 0, func() error { return nil })
	if err := <-ch; err == nil {
		t.Fatal("missing error")
	}
}
