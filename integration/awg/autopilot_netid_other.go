// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin

package awgadapter

// currentNetworkIdentity is not implemented on this platform yet; Autopilot
// then works without a per-network memory.
func currentNetworkIdentity() (gateway, mac string) { return "", "" }

// currentNetworkIdentitySupported is false: without an identity source the
// device is assumed to be online.
const currentNetworkIdentitySupported = false
