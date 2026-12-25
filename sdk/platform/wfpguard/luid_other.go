// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package wfpguard

import "errors"

// LUIDForAlias is Windows-only.
func LUIDForAlias(string) (uint64, error) { return 0, errors.New("adapter LUIDs are Windows-only") }
