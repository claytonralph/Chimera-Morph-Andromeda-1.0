// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package awgadapter

// RecoverStaleResolver repairs resolver state left by an interrupted Linux
// full-tunnel session. Other platforms keep VPN DNS on the tunnel
// interface, which disappears with it, so there is nothing to recover.
func RecoverStaleResolver(logf func(string, string, ...any)) error { return nil }
