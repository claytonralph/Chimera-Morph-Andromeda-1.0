// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"bytes"
	"chimera.dev/chimeraapp/internal/releasecheck"
	"testing"
)

func TestBatch46NilReleaseReport(t *testing.T) {
	var output *bytes.Buffer
	defer func() {
		if recover() != nil {
			t.Error("typed nil report writer panicked")
		}
	}()
	if err := writeReleaseCheckResult(output, releasecheck.Result{}); err == nil {
		t.Fatal("nil report writer accepted")
	}
}
