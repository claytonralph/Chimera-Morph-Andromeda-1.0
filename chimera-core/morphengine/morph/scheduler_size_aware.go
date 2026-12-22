// SPDX-License-Identifier: Apache-2.0

package chimeramorph

// V6.1 is an opt-in, sender-only coordination policy. It prioritizes the
// existing bounded extra-padding budget toward small *inner* IP datagrams,
// which avoids using cryptographic padding bytes as an activity classifier.
// These are rough size classes, NOT application or traffic identification.
const (
	SchedulerSmallMax      = 320
	SchedulerBulkMin       = 901
	SchedulerMaxPacedBatch = 4
)

// SchedulerPaddingCap allocates existing optional padding by inner IP size.
// It cannot increase the operator's cap, nor alter base WireGuard/AWG padding.
// All negative or empty sizes fail conservatively to no additional padding.
func SchedulerPaddingCap(configuredCap, innerSize int) int {
	if configuredCap <= 0 || innerSize <= 0 {
		return 0
	}
	if innerSize <= SchedulerSmallMax {
		return configuredCap
	}
	if innerSize >= SchedulerBulkMin {
		return 0
	}
	return configuredCap / 2
}

// SchedulerPaceBatch gates optional timing only on small data-only batches.
// The caller must independently exclude keepalives and handshakes and obey
// the safety governor. Skipped batches must not update the pacing history.
func SchedulerPaceBatch(count int, allSmall bool) bool {
	return count > 0 && count <= SchedulerMaxPacedBatch && allSmall
}
