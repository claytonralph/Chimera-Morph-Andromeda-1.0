// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import ()

type ProbeGovernorConfig struct {
	PacketsPerSecond float64
	Burst            int
	MaxEntries       int
	// At capacity, first-time sources must also pass this short-lived budget.
	// Both controls are optional; zero selects conservative defaults.
	ChurnPacketsPerSecond float64
	ChurnBurst            int
}

type ProbeGovernorStats struct {
	Tracked       int
	Admitted      uint64
	DropsRate     uint64
	DropsInvalid  uint64
	DropsChurn    uint64
	Untracked     uint64
	Evictions     uint64
	BadMAC1       uint64
	BadHandshake  uint64
	Authenticated uint64
}

type ProbeKind uint8

const (
	ProbeBadMAC1 ProbeKind = iota
	ProbeBadHandshake
)

type Verdict uint8

const (
	Admit Verdict = iota
	DropRate
	DropInvalid
)
