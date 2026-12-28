// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin

// Original Chimera integration glue. No upstream implementation copied.
package awgadapter

// BlockLeftBehind is false on platforms without a full tunnel.
func BlockLeftBehind() (bool, error) { return false, nil }

// RecoverHost has nothing to undo on platforms without a full tunnel.
func RecoverHost(func(string, string, ...any)) error { return nil }
