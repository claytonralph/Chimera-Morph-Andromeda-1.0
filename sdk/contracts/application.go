// SPDX-License-Identifier: Apache-2.0

// Chimera application status declarations relocated from integration/awg and
// receive counters projected from transport/quicbridge.
package contracts

import "context"

// ApplicationBackend is the application-facing lifecycle and readback boundary.
// ConnectContext accepts an opaque private profile understood by the chosen adapter.
// A successful return is not proof of peer authentication or packet delivery.
// Only the existing resource owner may implement admission and cleanup.
type ApplicationBackend interface {
	ConnectContext(context.Context, string, string) error
	Disconnect() error
	Status() Status
}

// SessionBackend additionally exposes the currently owned session's completion signal.
type SessionBackend interface {
	ApplicationBackend
	Wait() <-chan struct{}
}

// HidingStatus says how traffic patterns are hidden: the mode (off, light or
// strong), whether the server does the same in its direction, and how many
// cover packets this device sent.
type HidingStatus struct {
	Mode     string `json:"mode"`
	BothWays bool   `json:"both_ways"`
	Covers   uint64 `json:"covers"`
}

// Status is local readback, not an attestation of remote traffic delivery.
type Status struct {
	SessionStartedAt            string          `json:"session_started_at,omitempty"`
	ReceiveRecoveryState        string          `json:"receive_recovery_state"`
	RuntimeEvidenceAvailable    bool            `json:"runtime_evidence_available"`
	Carrier                     CarrierStatus   `json:"carrier"`
	Runtime                     RuntimeEvidence "json:\"runtime\""
	Active                      bool            "json:\"active\""
	ConnectionState             string          "json:\"connection_state\""
	StatusHint                  string          "json:\"status_hint\""
	RecentHandshakePeers        int             "json:\"recent_handshake_peers\""
	Connected                   bool            "json:\"connected\""
	Interface                   string          "json:\"interface\""
	PeerCount                   int             "json:\"peer_count\""
	RxBytes                     uint64          "json:\"rx_bytes\""
	TxBytes                     uint64          "json:\"tx_bytes\""
	LastHandshakeUnix           int64           "json:\"last_handshake_unix\""
	MorphPaddingDecisions       uint64          "json:\"morph_padding_decisions\""
	MorphPaddedPackets          uint64          "json:\"morph_padded_packets\""
	MorphPaddingBytes           uint64          "json:\"morph_padding_bytes\""
	CoreInboundPackets          uint64          "json:\"core_inbound_packets\""
	CoreOutboundPackets         uint64          "json:\"core_outbound_packets\""
	CoreDroppedPackets          uint64          "json:\"core_dropped_packets\""
	CoreInboundWriteErrors      uint64          "json:\"core_inbound_write_errors\""
	CoreInboundUncertainPackets uint64          "json:\"core_inbound_uncertain_packets\""
	DNSNote                     string          "json:\"dns_note\""
	FullTunnel                  bool            `json:"full_tunnel"`
	// IPv6 is what the full tunnel does with it: "tunnel" or "blocked".
	IPv6             string `json:"ipv6,omitempty"`
	VPNDNSConfigured bool   `json:"vpn_dns_configured"`
	ContinuousPQ     string `json:"continuous_pq,omitempty"` // post-quantum key renewal: starting, active, renewing, recovering
	PQRenewedAt      string `json:"pq_renewed_at,omitempty"`
	// SecondServer is set with two servers in a row: "waiting" or "connected".
	SecondServer string `json:"second_server,omitempty"`
	PQRenewals   uint64 `json:"pq_renewals,omitempty"`
	KillSwitch   bool   `json:"kill_switch"`
	LastError    string "json:\"last_error\""
	// Chimera Core readback (local evidence only, never remote delivery).
	Modules           []ModuleStatus       `json:"modules,omitempty"`
	ResearchStarted   uint64               `json:"research_started,omitempty"`
	ResearchCompleted uint64               `json:"research_completed,omitempty"`
	ResearchRejected  uint64               `json:"research_rejected,omitempty"`
	Mobility          []MobilityPeerStatus `json:"mobility,omitempty"`
	// Autopilot is the live transport choice of Chimera Autopilot (nil when
	// the profile does not enable it).
	Autopilot *AutopilotStatus `json:"autopilot,omitempty"`
	// Internet: does the server pass this device's traffic on? checking, ok,
	// blocked or no_dns; empty when the profile cannot be judged.
	Internet string `json:"internet,omitempty"`
	// Hiding of traffic patterns on this connection (nil on a server).
	Hiding *HidingStatus `json:"hiding,omitempty"`
}

// ModuleStatus is one Chimera module's activation state.
type ModuleStatus struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// MobilityPeerStatus is one peer's Chimera endpoint-mobility readback.
type MobilityPeerStatus struct {
	Peer       PeerID `json:"peer"`
	Mode       string `json:"mode"`
	Current    string `json:"current_endpoint"`
	State      string `json:"state,omitempty"`
	LastResult string `json:"last_result,omitempty"`
	Switches   uint64 `json:"switches"`
	Confirmed  uint64 `json:"confirmed"`
	Rollbacks  uint64 `json:"rollbacks"`
	Failures   uint64 `json:"failures"`
}

// Running means the managed worker is alive, not that VPN traffic is verified.
// AuthenticatedEvidence means recent carrier activity, not VPN delivery.
type CarrierStatus struct {
	Mode                  string             `json:"mode"`
	Role                  string             `json:"role,omitempty"`
	Running               bool               `json:"running"`
	AuthenticatedEvidence bool               `json:"authenticated_carrier_evidence"`
	HealthyPaths          int                `json:"healthy_paths"`
	OversizeDrops         uint64             `json:"oversize_drops"`
	HTTP3Receive          *HTTP3ReceiveStats `json:"http3_receive,omitempty"`
	StoppedUnexpectedly   bool               `json:"stopped_unexpectedly"`
	// Supervised carriers only. Connecting means no carrier instance is
	// currently established (initial dial or re-establishment after a worker
	// exit); Restarts counts worker re-establishments; LastError is the most
	// recent local carrier error, never key material.
	Connecting bool   `json:"connecting"`
	Restarts   uint64 `json:"restarts"`
	LastError  string `json:"last_error,omitempty"`
}

// HTTP3ReceiveStats counts local receive events only, not network loss.
type HTTP3ReceiveStats struct {
	Enqueued          uint64 `json:"enqueued"`
	Overflow          uint64 `json:"overflow"`
	Abandoned         uint64 `json:"abandoned"`
	Forwarded         uint64 `json:"forwarded"`
	WriteErrors       uint64 `json:"write_errors"`
	Invalid           uint64 `json:"invalid"`
	Stale             uint64 `json:"stale"`
	HighWater         uint64 `json:"high_water"`
	QueueDepth        int64  `json:"queue_depth"`
	ReassemblyEvicted uint64 `json:"reassembly_evicted"`
}

// RuntimeEvidence is local engine and dataplane observation.
type RuntimeEvidence struct {
	MobilityObservationEnabled bool
	BioCoreObservationEnabled  bool
	TransportRetries           uint64
	TransportExhausted         uint64
	TransportHandshakes        uint64
	MobilityObservedPeers      uint64
	MobilityEndpointChanges    uint64
	MobilityConfiguredMatches  uint64
	SurvivalActivePeers        uint64
	SurvivalEvents             uint64
	MemoryActivePeers          uint64
	MemorySamples              uint64
	MemoryInboundPeers         uint64
	MemoryLocalErrors          uint64

	GenomeDecisions          uint64
	GenomeReadyPeers         uint64
	GenomeBudgetBytes        uint64
	LocalSendBatches         uint64
	LocalSendFailures        uint64
	AuthenticatedPeerPackets uint64
	TimingBatches            uint64
	ObserverBatches          uint64
}

// CleanupUnconfirmed identifies contradictory positive backend evidence or
// an explicit cleanup failure. It is not proof of native resource absence:
// the original resource owner's successful cleanup is still required.
func (s Status) CleanupUnconfirmed() bool {
	return s.Active || s.Connected || s.Carrier.Running ||
		s.RuntimeEvidenceAvailable || s.ConnectionState == "cleanup_failed"
}

// AutopilotStatus explains what Chimera Autopilot is doing and why.
type AutopilotStatus struct {
	Active     string               `json:"active"`     // transport in use: direct, quic, http3, tls
	Healthy    bool                 `json:"healthy"`    // authenticated traffic is flowing on it
	Threat     int                  `json:"threat"`     // 0 none .. 4 severe interference
	Assessment string               `json:"assessment"` // plain-language reading of the network
	LastReason string               `json:"last_reason,omitempty"`
	Switches   int                  `json:"switches"`
	Remembered string               `json:"remembered,omitempty"`
	Rungs      []AutopilotRungState `json:"rungs"`
	// Ready lists the transports of the backup connections that are open.
	Ready []string `json:"ready"`
	// Chimera Intelligence: hypotheses about the adversary, the
	// countermeasures in force, and the Morph shaping posture.
	Threats            []AutopilotThreat `json:"threats"`
	Actions            []string          `json:"actions"`
	Posture            string            `json:"posture,omitempty"`
	RotateEverySeconds float64           `json:"rotate_every_seconds,omitempty"`
	// Live quality of the active transport from round-trip probes.
	ProbeLoss  float64 `json:"probe_loss"`
	ProbeRTTms float64 `json:"probe_rtt_ms"`
	RateKbps   float64 `json:"rate_kbps"`       // latest download rate on the active transport
	Shape      string  `json:"shape,omitempty"` // the evolving Morph traffic shape, when one is in use
	Probes     int     `json:"probes"`
}

// AutopilotThreat is one hypothesis about the adversary.
type AutopilotThreat struct {
	Kind         string   `json:"kind"`
	Confidence   float64  `json:"confidence"`
	Evidence     []string `json:"evidence"`
	TimerSeconds float64  `json:"timer_seconds,omitempty"` // connection_kill_timer only
}

// AutopilotRungState is one transport on the Autopilot ladder.
type AutopilotRungState struct {
	Name         string  `json:"name"`
	Active       bool    `json:"active"`
	Failures     int     `json:"failures"`
	BackoffUntil string  `json:"backoff_until,omitempty"`
	Score        float64 `json:"score"` // Intelligence's estimated chance of success, cost-adjusted
}
