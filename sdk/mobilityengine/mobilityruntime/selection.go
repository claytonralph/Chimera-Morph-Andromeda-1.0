// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

// Chimera's independent, side-effect-free mobility selection layer. The
// AmneziaWG device adapter supplies an authenticated/session snapshot under
// its endpoint lock and alone handles timers, state mutations, and sends.

import (
	"io"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

// ScheduledSelection describes an operator-provisioned scheduled port-hop
// decision. The adapter must still recheck the candidate and session under
// its endpoint lock at the moment a hop is started.
type ScheduledSelection struct {
	Current     string
	Candidates  []string
	Blocked     bool
	HasSession  bool
	HopInFlight bool
	Entropy     io.Reader
}

type ScheduledDecision struct {
	Index          int
	Status         string // empty means retain the previous diagnostic
	EntropyFailure bool
	EntropySuccess bool
}

// SelectScheduledPort never falls back to a predictable target if entropy
// fails. Preserves the existing selection draw even if a hop is in flight;
// the device's generation check still guards the eventual network operation.
func SelectScheduledPort(s ScheduledSelection) ScheduledDecision {
	out := ScheduledDecision{Index: -1}
	if s.Current == "" || s.Blocked {
		return out
	}
	if !s.HasSession {
		out.Status = "no_session"
		return out
	}
	eligible, _, err := Candidates(s.Current, s.Candidates, false)
	if err != nil {
		return out
	}
	index, err := devicepolicy.RandomIndex(eligible, s.Entropy)
	if err != nil {
		if len(eligible) > 0 {
			out.EntropyFailure = true
			out.Status = "failed_entropy"
		}
		return out
	}
	out.EntropySuccess = true
	if !s.HopInFlight {
		out.Index = index
	}
	return out
}

// ScheduledIPSelection is the complete detached authority snapshot for one
// operator-configured, scheduled cross-IP probe. The backend samples it under
// endpoint.Mutex. Chimera Core owns both the generation fence and the choice;
// the backend alone establishes encrypted reachability and changes routes.
type ScheduledIPSelection struct {
	Current                              string
	Candidates                           []string
	ExpectedGeneration, ActiveGeneration uint64
	Interval                             time.Duration
	PeerRunning, Blocked, HasSession     bool
	Entropy                              io.Reader
}

// SelectScheduledIP refuses stale, disabled, conflicting, unestablished and
// entropy-less decisions. It cannot discover endpoints, change peer identity,
// mutate the device or initiate packets. Only distinct configured IPs qualify.
func SelectScheduledIP(s ScheduledIPSelection) ScheduledDecision {
	out := ScheduledDecision{Index: -1}
	if !ActiveTick(s.ExpectedGeneration, s.ActiveGeneration, s.Interval, s.PeerRunning) || s.Current == "" || s.Blocked {
		return out
	}
	if !s.HasSession {
		out.Status = "no_session"
		return out
	}
	_, ips, err := Candidates(s.Current, s.Candidates, false)
	if err != nil || len(ips) == 0 {
		return out
	}
	index, err := devicepolicy.RandomIndex(ips, s.Entropy)
	if err != nil {
		out.Status = "failed_entropy"
		out.EntropyFailure = true
		return out
	}
	out.Index = index
	out.EntropySuccess = true
	return out
}

// AutoSelection is a raw, immutable authenticated-transport snapshot. The
// adapter must not turn the observed flags or timestamps into a competing
// eligibility decision; the Mobility Engine alone applies those policies.
// No backend sockets, peer keys, device structs or timers cross this boundary.
type AutoSelection struct {
	Current             string
	Candidates          []string
	FailoverEnabled     bool
	VerifiedIPEnabled   bool
	PortHopInterval     time.Duration
	IPHopInterval       time.Duration
	DisableRoaming      bool
	ProbePending        bool
	HopPreparing        bool
	HopProbing          bool
	HopReady            bool
	HasSession          bool
	AuthenticatedAtNano int64
	ObservedAt          time.Time
	PreferIP            bool
	Entropy             io.Reader
}

type AutoDecision struct {
	Index          int
	UseIP          bool
	Status         string // empty means leave the existing diagnostic unchanged
	EntropyFailure bool
	EntropySuccess bool
}
