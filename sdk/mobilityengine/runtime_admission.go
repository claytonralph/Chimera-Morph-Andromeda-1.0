// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/mobilityengine/mobilityruntime"
)

// PortHopStart is a snapshot taken under the backend's endpoint lock. The
// engine is authoritative for manual, scheduled and automatic hop admission;
// the backend retains entropy generation, AEAD packet submission and timers.
type PortHopStart struct {
	Index                                                     int
	Current                                                   string
	Candidates                                                []string
	Scheduled                                                 bool
	HasPortGeneration, HasAutoGeneration                      bool
	RequestedPortGeneration, CurrentPortGeneration            uint64
	RequestedAutoGeneration, CurrentAutoGeneration            uint64
	AutoInterval, HopInterval, IPHopInterval                  time.Duration
	Running, HasSession, DisableRoaming, Failover, VerifiedIP bool
	ProbePending, HopInFlight                                 bool
}

func ValidatePortHopStart(s PortHopStart) error {
	// Only Core grants permission to a scheduled port hop. An adapter timer
	// may select an index, unlock, and race with a disable-and-reenable cycle.
	// Matching the current interval alone does not distinguish old callbacks.
	if s.HasPortGeneration && s.HasAutoGeneration {
		return errors.New("port and automatic scheduler authorities cannot be combined")
	}
	if s.Scheduled {
		switch {
		case s.HasPortGeneration:
			if s.HopInterval <= 0 || s.AutoInterval != 0 || s.RequestedPortGeneration != s.CurrentPortGeneration {
				return errors.New("scheduled port hop generation or policy changed before initiation")
			}
		case s.HasAutoGeneration:
			if s.AutoInterval <= 0 || s.HopInterval != 0 || s.RequestedAutoGeneration != s.CurrentAutoGeneration {
				return errors.New("automatic port hop generation or policy changed before initiation")
			}
		default:
			return errors.New("scheduled port hop requires a current Core generation grant")
		}
	} else if s.HasPortGeneration || s.HasAutoGeneration || s.HopInterval != 0 || s.IPHopInterval != 0 || s.AutoInterval != 0 {
		return errors.New("scheduled hop and manual hop authority are mutually exclusive")
	}

	if !s.Running || !s.HasSession {
		return errors.New("established encrypted session required")
	}
	if s.DisableRoaming || s.Failover || s.VerifiedIP || s.IPHopInterval != 0 || s.ProbePending {
		return errors.New("hop conflicts with roaming, failover or existing probe")
	}
	if s.HopInFlight {
		return errors.New("hop already in progress")
	}
	if s.Index < 0 || s.Index >= len(s.Candidates) || s.Current == "" {
		return errors.New("hop target is not configured")
	}
	current, err := netip.ParseAddrPort(s.Current)
	if err != nil {
		return err
	}
	target, err := netip.ParseAddrPort(s.Candidates[s.Index])
	if err != nil || target.Addr() != current.Addr() || target.Port() == current.Port() {
		return errors.New("hop must change port on the same configured server IP")
	}
	return nil
}

// IPProbeStart covers all live operator-initiated cross-IP probe admission.
type IPProbeStart struct {
	Index                                                                  int
	Current                                                                string
	Candidates                                                             []string
	DeviceUp, Running, Failover, DisableRoaming, ProbePending, HopInFlight bool
	HopInterval, IPHopInterval, AutoInterval                               time.Duration
}

type AutoSchedule struct {
	Interval                                                                   time.Duration
	Current                                                                    string
	Candidates                                                                 []string
	RelayOnly, DisableRoaming, Failover, VerifiedIP, ProbePending, HopInFlight bool
	HopInterval, IPHopInterval                                                 time.Duration
}

type PortSchedule struct {
	Interval                                                        time.Duration
	Current                                                         string
	Candidates                                                      []string
	Failover, VerifiedIP, DisableRoaming, ProbePending, HopInFlight bool
	IPHopInterval, AutoInterval                                     time.Duration
}

func ValidatePortSchedule(s PortSchedule) error {
	if s.Interval != 0 && (s.Interval < 30*time.Second || s.Interval > time.Hour) {
		return errors.New("hop interval must be 0 or 30..3600 seconds")
	}
	if s.Interval == 0 {
		return nil
	}
	if s.Failover || s.VerifiedIP || s.IPHopInterval != 0 || s.AutoInterval != 0 || s.DisableRoaming || s.ProbePending || s.HopInFlight {
		return errors.New("scheduled hopping conflicts with ongoing mobility activity")
	}
	if !devicepolicy.PoolHasSameIPPorts(s.Candidates) || s.Current == "" {
		return errors.New("scheduled hopping requires two configured ports on the active server IP")
	}
	ports, _, err := mobilityruntime.Candidates(s.Current, s.Candidates, false)
	if err != nil {
		return err
	}
	if len(ports) == 0 {
		return errors.New("no alternative port on active server")
	}
	return nil
}

// IPSchedule is a transport-free snapshot for admission of a standalone,
// operator-provisioned IP rotation schedule. All policy remains in Core;
// timers, endpoint locks, sessions and authenticated sends remain in Device.
type IPSchedule struct {
	Interval                                                                   time.Duration
	Current                                                                    string
	Candidates                                                                 []string
	RelayOnly, DisableRoaming, Failover, VerifiedIP, ProbePending, HopInFlight bool
	HopInterval, AutoInterval                                                  time.Duration
}

func ValidateIPSchedule(s IPSchedule) error {
	if s.Interval != 0 && (s.Interval < 30*time.Second || s.Interval > time.Hour) {
		return errors.New("random IP interval must be 0 or 30..3600 seconds")
	}
	if s.Interval == 0 {
		return nil
	}
	if s.RelayOnly || s.DisableRoaming || s.Failover || s.VerifiedIP || s.ProbePending || s.HopInFlight ||
		s.HopInterval != 0 || s.AutoInterval != 0 {
		return errors.New("random IP schedule conflicts with active mobility or relay-only transport")
	}
	if s.Current == "" || !devicepolicy.PoolHasDifferentIP(s.Candidates) {
		return errors.New("random IP schedule requires operator-provisioned distinct-IP endpoints")
	}
	_, ips, err := mobilityruntime.Candidates(s.Current, s.Candidates, false)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return errors.New("no alternate IP for current endpoint")
	}
	return nil
}

type VerifiedIPFailover struct {
	Enable                                              bool
	Current                                             string
	Candidates                                          []string
	Failover, ProbePending, DisableRoaming, HopInFlight bool
	HopInterval, IPHopInterval, AutoInterval            time.Duration
}

func ValidateVerifiedIPFailover(s VerifiedIPFailover) error {
	if !s.Enable {
		return nil
	}
	if s.Failover || s.HopInterval != 0 || s.IPHopInterval != 0 || s.AutoInterval != 0 || s.ProbePending || s.DisableRoaming || s.HopInFlight {
		return errors.New("verified IP failover conflicts with another mobility policy")
	}
	if !devicepolicy.PoolHasDifferentIP(s.Candidates) || s.Current == "" {
		return errors.New("distinct-IP endpoint pool and active endpoint required")
	}
	return nil
}

type EndpointFailover struct {
	Enable, ProbePending, VerifiedIP         bool
	HopInterval, IPHopInterval, AutoInterval time.Duration
	CandidateCount                           int
}

func ValidateEndpointFailover(s EndpointFailover) error {
	if s.Enable && (s.ProbePending || s.HopInterval != 0 || s.IPHopInterval != 0 || s.AutoInterval != 0 || s.VerifiedIP) {
		return errors.New("cannot enable failover during endpoint probe")
	}
	if s.Enable && s.CandidateCount < 2 {
		return errors.New("automatic failover requires at least two configured candidates")
	}
	return nil
}

// EndpointSelectionIndex accepts only candidates provisioned by the operator.
func ValidateEndpointSelectionIndex(index, candidateCount int) error {
	if index < 0 || index >= candidateCount {
		return fmt.Errorf("candidate index %d out of range", index)
	}
	return nil
}
