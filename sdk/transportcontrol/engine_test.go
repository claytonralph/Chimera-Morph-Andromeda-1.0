// SPDX-License-Identifier: Apache-2.0

package transportcontrol

import (
	"testing"
	"time"

	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

func TestDecideRetransmit(t *testing.T) {
	if DecideRetransmit(3, 3) != RetryInitiate {
		t.Fatal("attempt at the limit must still initiate")
	}
	if DecideRetransmit(4, 3) != RetryExhausted {
		t.Fatal("attempt past the limit must be exhausted")
	}
}

func TestArbitrateRetryOrder(t *testing.T) {
	var calls []string
	op := func(name string, result bool) func() bool {
		return func() bool { calls = append(calls, name); return result }
	}
	if ArbitrateRetry(RetryOperations{VerifiedIP: op("verified", true), HomeFallback: op("home", true), EndpointFailover: op("failover", true)}) != true {
		t.Fatal("a verified-IP attempt must report that it handled the retry")
	}
	if len(calls) != 1 || calls[0] != "verified" {
		t.Fatalf("verified-IP attempt did not preempt the others: %v", calls)
	}
	calls = nil
	if ArbitrateRetry(RetryOperations{VerifiedIP: op("verified", false), HomeFallback: op("home", false), EndpointFailover: op("failover", false)}) {
		t.Fatal("ordinary retransmission must continue when no verified IP is used")
	}
	if len(calls) != 3 || calls[1] != "home" || calls[2] != "failover" {
		t.Fatalf("home fallback must run before endpoint failover: %v", calls)
	}
	if ArbitrateRetry(RetryOperations{}) {
		t.Fatal("no operations must not claim the retry")
	}
}

func TestObserveRetryAndSessionFeedback(t *testing.T) {
	config := &morph.DeviceConfig{}
	peer := &morph.PeerRuntime{}
	t0 := time.Unix(1000, 0)
	ObserveRetry(config, peer, t0)
	if peer.Feedback.Level() != 0 {
		t.Fatal("feedback changed while Morph is off")
	}
	config.Enabled.Store(true)
	config.Adaptive.Store(true)
	ObserveRetry(config, peer, t0)
	if peer.Feedback.Level() != 2 {
		t.Fatalf("handshake retry level %d, want 2", peer.Feedback.Level())
	}
	ObserveSessionEstablished(config, peer, t0.Add(time.Minute))
	if peer.Feedback.Level() != 1 {
		t.Fatalf("established session level %d, want 1", peer.Feedback.Level())
	}
}
