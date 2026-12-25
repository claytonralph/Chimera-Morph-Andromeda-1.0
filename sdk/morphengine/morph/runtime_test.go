// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestPeerRuntimeInitIsOneShot(t *testing.T) {
	var runtime PeerRuntime
	if err := runtime.Init(PeerRuntimeConfig{}); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Init(PeerRuntimeConfig{}); err == nil {
		t.Fatal("second Init unexpectedly succeeded")
	}
}

func TestPeerRuntimeZeroValueSupportsControllerUse(t *testing.T) {
	var runtime PeerRuntime
	now := time.Unix(1_800_000_100, 0)
	_ = runtime.Controller.Next(now, 1)
	runtime.Feedback.Observe(now, SignalHandshakeRetry)
	if runtime.Feedback.Level() != 2 {
		t.Fatal("zero-value policy controllers should be usable")
	}
}
