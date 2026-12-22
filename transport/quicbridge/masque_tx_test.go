// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
package quicbridge

import (
	"context"
	"testing"
	"time"
)

func TestH3TXHeartbeatWatchIndependent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	expired := make(chan struct{})
	go watchMasqueHeartbeat(ctx, time.Millisecond, 2*time.Millisecond, func() time.Time { return time.Now().Add(-time.Second) }, func() { close(expired) })
	select {
	case <-expired:
	case <-time.After(time.Second):
		t.Fatal("watchdog stalled")
	}
}
