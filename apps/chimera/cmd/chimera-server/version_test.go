// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"
)

func TestServerVersionMatchesRelease(t *testing.T) {
	raw, err := os.ReadFile("../../../../VERSION")
	if err != nil {
		t.Skip("VERSION not present (module built outside the repository)")
	}
	if got := strings.TrimSpace(string(raw)); got != serverVersion {
		t.Fatalf("serverVersion %q, VERSION %q", serverVersion, got)
	}
}
