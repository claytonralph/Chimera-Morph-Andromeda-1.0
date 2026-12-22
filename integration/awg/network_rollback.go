// SPDX-License-Identifier: Apache-2.0

package awgadapter

import "chimera.dev/platform"

func networkSetupFailure(cause, rollback error) error { return platform.SetupFailure(cause, rollback) }
