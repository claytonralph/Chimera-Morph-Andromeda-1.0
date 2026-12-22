// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"strings"
	"testing"
)

func TestBatch34DisplayNormalizesBeforeRedaction(t *testing.T) {
	// The test uses only a synthetic credential and local display input.
	raw := "PrivateKey\u200b: synthetic-fixture"
	if strings.Contains(localDisplayMessage(raw), "synthetic-fixture") {
		t.Fatal("credential remained in display")
	}
}
