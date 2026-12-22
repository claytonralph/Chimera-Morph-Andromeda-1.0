// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"
)

func TestAppVersionMatchesRelease(t *testing.T) {
	raw, err := os.ReadFile("../../VERSION")
	if err != nil {
		t.Skip("VERSION not present (module built outside the repository)")
	}
	if got := strings.TrimSpace(string(raw)); got != appVersion {
		t.Fatalf("appVersion %q, VERSION %q", appVersion, got)
	}
}
