// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"

var errNetworkPlanReadback = c.ErrNetworkPlanReadback

// Keep the native readback mechanisms here, while Core owns the decision to
// commit or compensate an already-authorised network resource transaction.
func confirmAppliedNetworkPlan(cleanup func() error, setupErr error, confirm func() error) (func() error, error) {
	return c.ConfirmNetworkSetup(cleanup, setupErr, confirm)
}
