// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"errors"
	"testing"
)

func TestNetworkCommitPartialSetupCompensates(t *testing.T) {
	setup := errors.New("fixture setup failed")
	failure := errors.New("fixture compensation failed")
	for _, undoErr := range []error{nil, failure} {
		calls := 0
		cleanup, err := confirmAppliedNetworkPlan(func() error { calls++; return undoErr }, setup, func() error { t.Fatal("readback after failed setup"); return nil })
		var rollback *RollbackError
		if cleanup != nil || !errors.Is(err, setup) || calls != 1 || errors.As(err, &rollback) != (undoErr != nil) || (undoErr != nil && !errors.Is(err, undoErr)) {
			t.Errorf("partial setup lost cleanup evidence: calls=%d err=%v", calls, err)
		}
	}
}
