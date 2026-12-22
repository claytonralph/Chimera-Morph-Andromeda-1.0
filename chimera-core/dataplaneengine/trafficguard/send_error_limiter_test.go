// SPDX-License-Identifier: Apache-2.0

package trafficguard

import (
	"testing"
	"time"
)

func TestSendErrorLogLimiterSuppressesWithinInterval(t *testing.T) {
	var l SendErrorLogLimiter
	t0 := time.Unix(1000, 0)
	if emit, n, prev := l.Failure(t0, "a"); !emit || n != 0 || prev != "" {
		t.Fatalf("first failure: emit=%t suppressed=%d previous=%q", emit, n, prev)
	}
	for i := 1; i <= 3; i++ {
		if emit, _, _ := l.Failure(t0.Add(time.Duration(i)*time.Second), "b"); emit {
			t.Fatalf("failure %d inside the interval was emitted", i)
		}
	}
	emit, n, prev := l.Failure(t0.Add(SendErrorLogInterval), "c")
	if !emit || n != 3 || prev != "b" {
		t.Fatalf("after the interval: emit=%t suppressed=%d previous=%q", emit, n, prev)
	}
}

func TestSendErrorLogLimiterRecoveryResets(t *testing.T) {
	var l SendErrorLogLimiter
	t0 := time.Unix(1000, 0)
	l.Failure(t0, "a")
	l.Failure(t0.Add(time.Second), "b")
	if n, last := l.Recovery(); n != 1 || last != "b" {
		t.Fatalf("recovery summary: suppressed=%d last=%q", n, last)
	}
	// The next outage reports its first failure immediately.
	if emit, n, _ := l.Failure(t0.Add(2*time.Second), "c"); !emit || n != 0 {
		t.Fatalf("first failure after recovery: emit=%t suppressed=%d", emit, n)
	}
}

func TestSendErrorLogLimiterClockStepBackEmits(t *testing.T) {
	var l SendErrorLogLimiter
	t0 := time.Unix(1000, 0)
	l.Failure(t0, "a")
	if emit, _, _ := l.Failure(t0.Add(-time.Second), "b"); !emit {
		t.Fatal("a failure dated before the last log was suppressed")
	}
}
