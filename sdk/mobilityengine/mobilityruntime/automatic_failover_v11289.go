// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

// Automatic mobility policy belongs exclusively to Chimera Mobility Engine.
// Adapter-owned facts (timer activity, authenticated traffic and current
// endpoint) are immutable observations, not permission to move a route.
const (
	AutomaticFailoverRetryThreshold uint32 = 3
	AutomaticFailoverCooldown              = 30 * time.Second
	AutomaticFailoverQuietWindow           = 30 * time.Second
	VerifiedIPRetryCooldown                = 30 * time.Second
)

// EndpointFailoverSnapshot is evaluated under the adapter endpoint lock.
// Selecting a candidate has no side effects or authority to send packets.
type EndpointFailoverSnapshot struct {
	Now                 time.Time
	LastSwitch          time.Time
	RetryCount          uint32
	TimersActive        bool
	RecentAuthenticated bool
	FailoverEnabled     bool
	VerifiedIPEnabled   bool
	ProbePending        bool
	PortHopInterval     time.Duration
	IPHopInterval       time.Duration
	Selected            int
	Current             string
	Candidates          []string
}

func SelectAutomaticEndpointFailover(s EndpointFailoverSnapshot) int {
	if s.RetryCount < AutomaticFailoverRetryThreshold || !s.TimersActive || s.RecentAuthenticated ||
		!s.FailoverEnabled || s.VerifiedIPEnabled || s.ProbePending ||
		s.PortHopInterval != 0 || s.IPHopInterval != 0 ||
		len(s.Candidates) < 2 || s.Now.Sub(s.LastSwitch) < AutomaticFailoverCooldown {
		return -1
	}
	return devicepolicy.PreferredFailoverCandidate(s.Candidates, s.Selected, s.Current)
}

// VerifiedIPFailoverSnapshot contains only status sampled by the adapter.
// The engine decides BOTH admission and selection of the next configured IP.
type VerifiedIPFailoverSnapshot struct {
	Now                 time.Time
	RetryCount          uint32
	TimersActive        bool
	RecentAuthenticated bool
	VerifiedIPEnabled   bool
	AutoInterval        time.Duration
	FailoverEnabled     bool
	PortHopInterval     time.Duration
	IPHopInterval       time.Duration
	ProbePending        bool
	Current             string
	Selected            int
	Candidates          []string
}

func (state *SchedulerState) SelectVerifiedIPFailover(s VerifiedIPFailoverSnapshot) int {
	if s.RetryCount < AutomaticFailoverRetryThreshold || !s.TimersActive || s.RecentAuthenticated ||
		(!s.VerifiedIPEnabled && s.AutoInterval == 0) || s.FailoverEnabled ||
		s.PortHopInterval != 0 || s.IPHopInterval != 0 || s.ProbePending || s.Current == "" {
		return -1
	}
	return state.VerifiedIPRetryCandidate(s.Now, VerifiedIPRetryCooldown, s.Selected, s.Current, s.Candidates, true)
}
