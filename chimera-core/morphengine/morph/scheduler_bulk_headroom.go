// SPDX-License-Identifier: Apache-2.0

package chimeramorph

// SchedulerPaddingCapV62 adds a strictly opt-in bulk headroom policy to the
// V6.1 size-aware scheduler. Disabled means byte-for-byte V6.1 semantics.
// Enabling it restores the operator-configured extra-padding ceiling for
// original inner-IP payloads of 901+ bytes. The caller STILL applies outer
// path/approved/learned MTU limits, the ciphertext message cap, adaptive
// feedback and Genome credit limits independently. This is a maximum extra
// padding allowance, not an instruction to pad every bulk packet.
func SchedulerPaddingCapV62(configuredCap, innerSize int, bulkHeadroom bool) int {
	if !bulkHeadroom || innerSize < SchedulerBulkMin {
		return SchedulerPaddingCap(configuredCap, innerSize)
	}
	if configuredCap <= 0 || innerSize <= 0 {
		return 0
	}
	return configuredCap
}
