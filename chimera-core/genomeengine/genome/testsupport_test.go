// SPDX-License-Identifier: Apache-2.0

// Entry points the tests drive. They live in a test file so they are not
// part of the shipped binaries.

package genome

import "time"

// TokenSnapshot reports current credits without granting elapsed-time refills.
// These are diagnostics, not a claim about delivered wire bytes.
func (b *HourlyBudget) TokenSnapshot() (available uint64, ready bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tokens, b.tokenReady
}

// SetTokenPolicy lets tests change the token policy at a known time; the
// device sets it once from its configuration (see ReserveDevicePolicies).
// It applies a control-plane transition at its actual timestamp.
// Already-earned credits are settled at the OLD refill rate up to now;
// subsequent idle time follows the NEW rate. Capacity zero freezes the bucket
// rather than minting fresh credits when re-enabled. Changes never reset the
// independent fixed-hour accounting window.
func (b *HourlyBudget) SetTokenPolicy(now time.Time, capacity, rate uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.setTokenPolicyLocked(now, capacity, rate, true)
}
