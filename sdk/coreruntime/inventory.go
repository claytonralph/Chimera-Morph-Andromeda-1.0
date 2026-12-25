// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package coreruntime

import (
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

// ModuleState is how a module participates in a running composition.
type ModuleState string

const (
	// StateActive: executing in this composition.
	StateActive ModuleState = "active"
	// StateDisabled: wired, but switched off by the selected Features.
	StateDisabled ModuleState = "disabled"
	// StateNeedsBackend: wired, but the backend does not advertise the
	// contracts.Capability the module needs.
	StateNeedsBackend ModuleState = "needs-backend-capability"
	// StateStandby: switched on and wired, waiting for the profile to give
	// it something to act on (for mobility: spare endpoints in EndpointPool).
	StateStandby ModuleState = "standby"
	// StateHost: activated by the application host or a platform service,
	// not by this composition (for example PQ, controller, carriers).
	StateHost ModuleState = "host-activated"
)

// Module is one row of the activation inventory.
type Module struct {
	Name   string
	Path   string
	State  ModuleState
	Detail string
}

// Composition describes what a host has composed, for Inventory.
type Composition struct {
	Features   Features
	Config     *morph.DeviceConfig
	Backend    contracts.Capabilities
	Interposer bool // a TunnelInterposer wraps the backend's packet port
	Mobility   bool // a MobilityController is running
	// MobilityConfigured: the profile names a mobility mode with spare
	// endpoints. Without it an enabled Mobility module is on standby.
	MobilityConfigured bool
	HostServices       HostServices
}

// HostServices records host-owned modules the session started.
type HostServices struct {
	// PQ: post-quantum preshared key renewal runs in this session.
	PQ bool
	// QUIC, TLS: the transport carries the tunnel now (client) or is
	// served (server). QUICReady, TLSReady: Autopilot can switch to it.
	QUIC, TLS, QUICReady, TLSReady bool
	// Netguard: the Linux kill switch is installed. Protection: the
	// Windows kill switch is installed.
	Netguard, Protection bool
	// Diagnostics: the host collects session diagnostics.
	Diagnostics bool
	// Autopilot: Chimera Autopilot is choosing the transport (client) or
	// serving its carriers (server).
	Autopilot bool
	// Disguise: Autopilot's carriers use the website disguise.
	Disguise bool
}

// carrierState is active while a transport carries the tunnel, standby
// while Autopilot can switch to it, and disabled otherwise.
func carrierState(inUse, ready bool) ModuleState {
	switch {
	case inUse:
		return StateActive
	case ready:
		return StateStandby
	}
	return StateDisabled
}

func pick(on bool, yes ModuleState, no ModuleState) ModuleState {
	if on {
		return yes
	}
	return no
}

// Inventory reports every Chimera module and its activation state. It is a
// pure function of the composition and has no side effects.
func Inventory(c Composition) []Module {
	f := c.Features
	stages := morphStages(c.Config)
	dp := c.Interposer
	host := c.HostServices
	needsDP := func(on bool) ModuleState {
		if !on {
			return StateDisabled
		}
		if !dp {
			return StateNeedsBackend
		}
		return StateActive
	}
	mob := StateDisabled
	if f.Mobility {
		switch {
		case c.Mobility:
			mob = StateActive
		case !c.MobilityConfigured:
			mob = StateStandby
		case !c.Backend.Has(contracts.CapabilityPeers):
			mob = StateNeedsBackend
		default:
			mob = StateDisabled
		}
	}
	return []Module{
		{"Contracts", "chimera.dev/contracts", StateActive, "typed backend, lifecycle, network and packet contracts"},
		{"Core runtime", "chimera.dev/coreruntime", StateActive, "backend-neutral composition root"},
		{"Configuration", "chimera.dev/configengine", StateActive, "typed profile, feature prerequisites, ordinary policy"},
		{"Device policy", "chimera.dev/devicepolicy", StateActive, "entropy, candidate pools, mobility states"},
		{"MORPH", "chimera.dev/morphengine/morph", needsDP(f.Morph), "adaptive shaping and timing on the plaintext side"},
		{"Timing", "chimera.dev/morphengine/morph", needsDP(f.Morph && f.Timing), "Morph pacing scheduler"},
		{"Safety", "chimera.dev/morphengine/morph", needsDP(f.Morph && f.Safety), "Morph pacing safety guard"},
		{"Genome", "chimera.dev/genomeengine", needsDP(f.Genome), "policy published through genomeengine"},
		{"Evolution", "chimera.dev/genomeengine/genome", needsDP(f.Genome && f.Evolution), "Genome evolution interval"},
		{"BioCore observer", "chimera.dev/morphengine/morph", needsDP(f.Observer), "read-only V9.3 observer, fusion and cognitive stages"},
		{"Survival", "chimera.dev/morphengine/morph", needsDP(f.Survival && stages.Survival), "read-only survival evidence"},
		{"Memory", "chimera.dev/morphengine/morph", needsDP(f.Memory && stages.Memory), "read-only per-peer memory"},
		{"BioCore research", "chimera.dev/morphengine", needsDP(f.Research && stages.Research), "Genome stage, experiments, recovery, safety, preflight, audit, snapshot"},
		{"Dataplane", "chimera.dev/dataplaneengine", needsDP(f.Morph || f.Observer), "per-peer packet runtime via TunnelInterposer"},
		{"Packet runtime", "chimera.dev/dataplaneengine/sendpolicy", needsDP(f.Morph || f.Observer), "send batch classification"},
		{"Send-error limiter", "chimera.dev/dataplaneengine/trafficguard", pick(c.Mobility, StateActive, mobilityIdle(f.Mobility, c.MobilityConfigured)), "bounds mobility actuation diagnostics"},
		{"Peer state", "chimera.dev/peerstate", needsDP(f.Morph || f.Observer), "inbound inner-traffic accounting"},
		{"Mobility", "chimera.dev/mobilityengine", mob, "port hopping, IP hopping, failover via contracts.PeerManager"},
		{"Transport control", "chimera.dev/transportcontrol", pick(c.Mobility || (dp && f.TransportControl), StateActive, StateDisabled), "retry arbitration and session feedback"},
		{"Lifecycle", "chimera.dev/contracts/lifecycle", StateActive, "generation-owned connect and disconnect"},
		{"Network policy", "chimera.dev/configengine/ordinarypolicy", StateActive, "route and gateway admission"},
		{"Diagnostics", "chimera.dev/controller/telemetry", pick(host.Diagnostics, StateActive, StateHost), "redacted session diagnostics"},
		{"Post-quantum", "chimera.dev/pq", pick(host.PQ, StateActive, StateDisabled), "renews the preshared key with ML-KEM-768 + X25519 inside the tunnel"},
		{"Intelligence", "chimera.dev/controller/intelligence", pick(host.Autopilot, StateActive, StateDisabled), "reads the adversary (blocking, kill timers, throttling) and plans countermeasures"},
		{"Autopilot", "chimera.dev/controller/autopilot", pick(host.Autopilot, StateActive, StateDisabled), "carries out Intelligence's plan: transport choice, rotation, Morph posture"},
		{"Kill switch (Linux)", "chimera.dev/netguard", pick(host.Netguard, StateActive, StateDisabled), "nftables guard: no traffic outside the tunnel"},
		{"Kill switch (Windows)", "chimera.dev/platform/wfpguard", pick(host.Protection, StateActive, StateDisabled), "Windows Filtering Platform guard: no traffic outside the tunnel"},
		{"QUIC / HTTP3", "chimera.dev/quicbridge", carrierState(host.QUIC, host.QUICReady), "QUIC datagram and MASQUE carriers"},
		{"TCP / TLS", "chimera.dev/tlsbridge", carrierState(host.TLS, host.TLSReady), "TLS 1.3 carrier on port 443 with padded frames"},
		{"Website disguise", "chimera.dev/door", pick(host.Disguise, StateActive, StateDisabled), "the server is an ordinary website to everyone but enrolled devices, who prove themselves inside TLS"},
	}
}

func morphStages(c *morph.DeviceConfig) (s struct{ Survival, Memory, Research bool }) {
	if c == nil {
		return
	}
	st := Stages(c)
	s.Survival, s.Memory, s.Research = st.Survival, st.Memory, st.Research
	return
}

// ModuleStatuses projects Inventory onto the neutral application status.
func ModuleStatuses(c Composition) []contracts.ModuleStatus {
	inv := Inventory(c)
	out := make([]contracts.ModuleStatus, 0, len(inv))
	for _, m := range inv {
		out = append(out, contracts.ModuleStatus{Name: m.Name, State: string(m.State), Detail: m.Detail})
	}
	return out
}

// mobilityIdle is the state of mobility helpers when no controller runs.
func mobilityIdle(enabled, configured bool) ModuleState {
	if enabled && !configured {
		return StateStandby
	}
	return StateDisabled
}
