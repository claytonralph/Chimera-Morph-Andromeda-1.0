// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package awgadapter

import (
	"errors"
	"testing"
)

func TestDeviceTerminationReadback(t *testing.T) {
	done := make(chan struct{})
	for _, signal := range []<-chan struct{}{nil, done} {
		if err := verifyDeviceTermination(signal); !errors.Is(err, errBackendTerminationUnconfirmed) {
			t.Fatal("missing or live termination signal accepted")
		}
	}
	close(done)
	if err := verifyDeviceTermination(done); err != nil {
		t.Fatal(err)
	}
}
