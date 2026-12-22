//go:build linux

// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"
)

func TestRequiredPQNeedsBuiltRuntime(t *testing.T) {
	saved := continuousPQAvailable
	defer func() { continuousPQAvailable = saved }()
	continuousPQAvailable = func() bool { return false }
	req := connectionRequest{Config: protectionProfile("ChimeraPQ = true", "10.8.0.0/24"), RequireContinuousPQ: true}
	if msg := unmetProtectionRequest(req); msg == "" {
		t.Fatal("a continuous PQ request must be refused when the runtime is not built in")
	}
}
