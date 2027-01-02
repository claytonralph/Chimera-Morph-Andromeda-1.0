// SPDX-License-Identifier: Apache-2.0

// Application composition only: read-only projection of existing evidence.
package main

import (
	"chimera.dev/chimeraapp/internal/processresources"
	"chimera.dev/contracts"
	h "chimera.dev/controller/telemetry/connectionhealth"
)

type applicationReadiness struct {
	Routing               string `json:"routing"`
	Netguard              string `json:"netguard"`
	DNS                   string `json:"dns"`
	ContinuousPQ          string `json:"continuous_pq"`
	Diagnostics           string `json:"diagnostics"`
	DiagnosticObservation string `json:"diagnostic_observation"`
	Dataplane             string `json:"dataplane"`
	Mobility              string `json:"mobility"`
	BioCore               string `json:"biocore"`
	Recovery              string `json:"recovery"`
	Lifecycle             string `json:"lifecycle"`
}

type applicationStatus struct {
	contracts.Status
	// BlockedByEarlierSession: a crashed session's kill switch still blocks the
	// internet. The user can connect again or restore the internet.
	BlockedByEarlierSession bool                 `json:"blocked_by_earlier_session"`
	Readiness               applicationReadiness `json:"readiness"`
	// Backup is set while Chimera moves to or uses a backup server.
	Backup *backupView `json:"backup,omitempty"`
	// SecondServerName: with two servers in a row, the one the internet sees.
	SecondServerName string `json:"second_server_name,omitempty"`
	// Blocking of ads and trackers by the server, for this device.
	Blocking         *blockingView            `json:"blocking,omitempty"`
	Health           *h.Snapshot              `json:"health,omitempty"`
	ProcessResources *processresources.Report `json:"process_resources,omitempty"`
}

func describeApplicationStatus(s contracts.Status, closing, diagnosticsWired bool) applicationStatus {
	r := applicationReadiness{
		Routing: "split_tunnel_only", Netguard: "not_attested", DNS: "not_attested", ContinuousPQ: "unavailable",
		Diagnostics: "unavailable", DiagnosticObservation: "unavailable", Dataplane: "unavailable", Mobility: "unavailable", BioCore: "unavailable", Recovery: "unavailable", Lifecycle: "available",
	}
	if diagnosticsWired {
		r.Diagnostics = "connected_advisory"
		r.DiagnosticObservation = "not_current"
	}
	if s.ConnectionState == "cleanup_failed" {
		r.Lifecycle = "cleanup_unconfirmed"
	} else if closing {
		r.Lifecycle = "closing"
	}
	if r.Lifecycle != "available" {
		s.Connected = false
	}
	live := s.Active && s.RuntimeEvidenceAvailable && s.Carrier.Running && !s.Carrier.StoppedUnexpectedly && r.Lifecycle == "available"
	switch s.ConnectionState {
	case "cleanup_failed", "backend_stopped", "carrier_stopped", "status_unavailable", "disconnected", "":
		live = false
		s.Connected = false
	}
	if live {
		if s.FullTunnel {
			r.Routing = "full_tunnel"
			if s.KillSwitch {
				r.Netguard = "kill_switch_active"
				if s.VPNDNSConfigured {
					r.DNS = "vpn"
				} else {
					r.DNS = "not_configured"
				}
			} else {
				// Routes are not proof that firewall protection is effective.
				r.Netguard = "protection_unconfirmed"
				s.Connected = false
				s.ConnectionState = "protection_unconfirmed"
				s.VPNDNSConfigured = false
			}
		}
		if s.ContinuousPQ != "" {
			r.ContinuousPQ = s.ContinuousPQ
		}
		r.Dataplane = "local_counters"
		r.Mobility = "not_observing"
		if s.Runtime.MobilityObservationEnabled {
			r.Mobility = "observation_only"
		}
		r.BioCore = "not_observing"
		if s.Runtime.BioCoreObservationEnabled {
			r.BioCore = "local_observation"
		}
		switch s.ReceiveRecoveryState {
		case "ready", "recovering", "exhausted", "local_inbound_resumed", "rebound_unverified":
			r.Recovery = s.ReceiveRecoveryState
		}
	} else {
		s.RuntimeEvidenceAvailable = false
		s.Connected = false
		// Do not expose stale protection claims when current evidence is absent.
		s.KillSwitch = false
		s.VPNDNSConfigured = false
		if s.FullTunnel {
			s.DNSNote = "Full-tunnel configuration exists; current protection and DNS evidence unavailable."
		}
		s.Internet = ""
		s.ContinuousPQ = ""
		s.PQRenewedAt = ""
		s.PQRenewals = 0
		// A stale positive state must not contradict the current evidence.
		if s.ConnectionState == "connected" || s.ConnectionState == "authenticated" {
			s.ConnectionState = "status_unavailable"
		}
	}
	// A split-tunnel configuration cannot attest full-tunnel protection.
	if !s.FullTunnel {
		s.KillSwitch = false
	}
	// A split tunnel or unavailable protection cannot claim VPN DNS.
	if !s.FullTunnel || !s.KillSwitch {
		s.VPNDNSConfigured = false
	}
	s.StatusHint = localDisplayMessage(s.StatusHint)
	s.DNSNote = localDisplayMessage(s.DNSNote)
	s.LastError = localDisplayMessage(s.LastError)
	s.Carrier.LastError = localDisplayMessage(s.Carrier.LastError)
	return applicationStatus{Status: s, Readiness: r}
}

// attachDiagnostic keeps advisory observation freshness separate from wiring.
// This projection never grants authority or infers peer traffic delivery.
func (s *applicationStatus) attachDiagnostic(snapshot *h.Snapshot) {
	s.Health = nil
	if s.Readiness.Diagnostics != "connected_advisory" {
		s.Readiness.DiagnosticObservation = "unavailable"
		return
	}
	s.Readiness.DiagnosticObservation = "not_current"
	if snapshot == nil || !s.Active || !s.RuntimeEvidenceAvailable || s.Readiness.Lifecycle != "available" {
		return
	}
	s.Health = snapshot
	s.Readiness.DiagnosticObservation = "current_advisory"
}
