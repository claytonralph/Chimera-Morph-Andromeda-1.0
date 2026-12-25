// SPDX-License-Identifier: Apache-2.0

package platform

import c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"

// RollbackError preserves the public platform API while Core owns the neutral
// compensation classification shared with backend adapters.
type RollbackError = c.NetworkRollbackError

func SetupFailure(cause, rollback error) error { return c.NetworkSetupFailure(cause, rollback) }

func onceCleanup(cleanup func() error) func() error { return c.OnceNetworkCleanup(cleanup) }
