// SPDX-License-Identifier: Apache-2.0

// V8.3 BIOCORE: time-bounded local UAPI telemetry admission only.
// A bounded sample window is NOT an atomic snapshot, remote authentication,
// proof of network reachability, or evidence of deliberate interference.
package chimeramorph

import "time"

const V83MaxCaptureSpan = 250 * time.Millisecond

// V83TelemetryWindow records when the on-demand GET began and finished reading
// the independent local health indicators. No network information is stored.
type V83TelemetryWindow struct {
	Started  time.Time
	Finished time.Time
	Reviewed time.Time
}

// V83WindowAssessment is advisory. It never authorizes a packet operation.
type V83WindowAssessment struct {
	Quality  string
	Evidence string
}

// AssessTelemetryWindowV83 checks freshness and the sampling interval. It
// deliberately does not imply cross-component transactional consistency.
func AssessTelemetryWindowV83(w V83TelemetryWindow) V83WindowAssessment {
	const local = "local_observation_unverified"
	switch {
	case w.Started.IsZero(), w.Finished.IsZero(), w.Reviewed.IsZero():
		return V83WindowAssessment{"invalid_or_stale", "unverified"}
	case w.Finished.Before(w.Started), w.Reviewed.Before(w.Finished):
		return V83WindowAssessment{"invalid_or_stale", "unverified"}
	case w.Finished.Sub(w.Started) > V83MaxCaptureSpan:
		return V83WindowAssessment{"overlong_capture", local}
	case w.Reviewed.Sub(w.Finished) > V82MaxSampleAge:
		return V83WindowAssessment{"invalid_or_stale", "unverified"}
	default:
		return V83WindowAssessment{"bounded_local_capture", local}
	}
}
