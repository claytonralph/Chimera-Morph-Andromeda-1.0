// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

// Original Chimera integration glue. No upstream implementation copied.
package awgadapter

// RecoverHost has nothing to undo on platforms without a full tunnel.
func RecoverHost(func(string, string, ...any)) error { return nil }
