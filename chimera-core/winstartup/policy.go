// SPDX-License-Identifier: Apache-2.0

// Package winstartup verifies, and keeps verifying, the Windows firewall
// lockdown that protects the full tunnel's interface. It does not install that
// policy; transport/netguard and transport/platform own it.
package winstartup
