// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profile

import (
	"fmt"
	"net/netip"
	"slices"
)

// Config is a typed application profile, not a backend command stream.
// BackendExtensions records presence only so neutral policy can refuse unsupported features.
type Config struct {
	Interface         InterfaceConfig
	Peers             []PeerConfig
	BackendExtensions bool
}
type InterfaceConfig struct {
	PrivateKey              string
	ListenPort              uint16
	FwMark                  uint32
	Addresses               []netip.Prefix
	DNS                     []netip.Addr
	MTU                     int
	AutoRoutes              bool
	ChimeraMorph            bool
	ChimeraMaxPadding       uint32
	ChimeraGenome           bool
	ChimeraObserver         bool
	ChimeraSurvival         bool
	ChimeraMemory           bool
	ChimeraMobility         bool
	ChimeraTransportControl bool
	ChimeraSafety           bool
	ChimeraEvolution        bool
	ChimeraHourlyBudget     uint64
	// Genome token bucket: padding may burst up to ChimeraTokenCapacity bytes
	// and then refills at ChimeraTokenRate bytes per second, so a long
	// transfer cannot spend the whole hourly budget at once. Capacity 0 turns
	// the bucket off; the hourly budget still applies.
	ChimeraTokenCapacity uint64
	ChimeraTokenRate     uint64
	ChimeraTiming        bool
	TimingJitterUS       uint32
	TimingGapUS          uint32
	// Optional Morph shaping controls. Zero values preserve the previous
	// behaviour exactly. All of them require ChimeraMorph; the shaping
	// controls take effect through the Timing scheduler.
	ChimeraPathIntelligence bool   // learn a path MTU ceiling for optional padding
	ChimeraBulkHeadroom     bool   // keep headroom for bulk packets (legacy shaping)
	ChimeraLivingPolicy     bool   // bound the shaping profile by feedback level
	ChimeraShapingProfile   uint32 // 0 legacy, 1 balanced, 2 performance, 3 diversity
	ChimeraOuterMTU         uint32 // 0 = derive from MTU; else 576..9000
	TimingMinSleepUS        uint32 // 0..1000: skip shorter pacing sleeps
	TimingPrecisionSpinUS   uint32 // 0..200: spin instead of sleeping below this
	// ChimeraEvolutionSeconds overrides the Genome evolution interval.
	ChimeraEvolutionSeconds uint32
	// MobilityMode selects Chimera endpoint mobility: "" or "off",
	// "porthop", "iphop", "failover" or "verifiedip". It needs ChimeraMobility
	// and at least one peer with an EndpointPool.
	MobilityMode            string
	MobilityIntervalSeconds uint32
	Carrier                 CarrierConfig
	// Post-quantum key renewal (ChimeraPQ = true): a hybrid ML-KEM-768 +
	// X25519 exchange inside the tunnel replaces the preshared key regularly.
	// PQControl is the server's in-tunnel exchange address.
	ChimeraPQ bool
	PQ        PQProfile
	// Autopilot lets Chimera pick the transport by itself (ChimeraAutopilot).
	Autopilot AutopilotProfile
}

// AutopilotProfile describes the transports Chimera Autopilot may use besides
// direct UDP. Credentials are inline base64 DER so that one profile text holds
// everything. On a client the addresses are the server's; on a server they
// are listen addresses.
type AutopilotProfile struct {
	Enabled    bool
	ServerName string   // TLS name of the server certificate
	CA         string   // base64 DER: carrier CA certificate (public)
	Cert       string   // base64 DER: this side's certificate
	Key        string   // base64 PKCS#8 DER: this side's private key (secret)
	ClientPins []string // server only: SHA-256 pins of admitted client certificates
	QUIC       string   // ip:port
	HTTP3      string   // ip:port
	TLS        string   // ip:port (TCP)
	// Site turns on the website disguise: the base64 DER website certificate
	// the server shows everyone (a client trusts exactly this certificate).
	// SiteKey (server only) is its base64 PKCS#8 DER key, SiteDir (server
	// only, optional) the folder of the website's files.
	Site, SiteKey, SiteDir string
	// Tunnels (client only) is how many connections are kept open at once:
	// the one in use and ready ones. 0 means the default, 1 keeps none ready.
	Tunnels int
}

// Rungs lists the configured transports in ladder order, direct first.
func (a AutopilotProfile) Rungs() []string {
	out := []string{"direct"}
	for _, r := range []struct{ name, addr string }{{"quic", a.QUIC}, {"http3", a.HTTP3}, {"tls", a.TLS}} {
		if r.addr != "" {
			out = append(out, r.name)
		}
	}
	return out
}

// PQProfile holds the post-quantum key renewal settings. Control is the
// server's in-tunnel exchange address (IPv4:port).
type PQProfile struct {
	Control string
}
type PeerConfig struct {
	PublicKey           string
	PresharedKey        string
	Endpoint            string
	AllowedIPs          []netip.Prefix
	PersistentKeepalive uint16
	// EndpointPool lists operator-provisioned alternative server endpoints
	// (IP:port literals) for Chimera mobility. Endpoint is always included.
	EndpointPool []string
}
type CarrierConfig struct {
	Mode, Role, Listen, Remote, Target string
	Cert, Key, CA, ServerName, PeerPin string
	Paths                              []string
	RelayPorts                         []string
	// Padding is "on" or "off" (empty means off). Only the TLS carrier
	// supports padded frames; both ends must use the same setting.
	Padding string
	// Door is set by Autopilot for the website disguise (QUIC, HTTP/3 and
	// TLS): a server's Cert/Key are then the website certificate, CA and
	// PeerPin admit device proofs; a client's CA is the website certificate
	// and Cert/Key the device credential that signs its proof. SiteDir is
	// the website's folder, AltSvc the server's HTTP/3 advertisement.
	Door            bool
	SiteDir, AltSvc string
}

// PaddedFrames reports whether the carrier uses padded frames.
func (c CarrierConfig) PaddedFrames() bool { return c.Padding == "on" }

// Snapshot returns independent mutable collections; the importer keeps backend values.
func (c Config) Snapshot() Config {
	c.Interface.Addresses = slices.Clone(c.Interface.Addresses)
	c.Interface.DNS = slices.Clone(c.Interface.DNS)
	c.Interface.Carrier.Paths = slices.Clone(c.Interface.Carrier.Paths)
	c.Interface.Carrier.RelayPorts = slices.Clone(c.Interface.Carrier.RelayPorts)
	c.Interface.Autopilot.ClientPins = slices.Clone(c.Interface.Autopilot.ClientPins)
	c.Peers = slices.Clone(c.Peers)
	for i := range c.Peers {
		c.Peers[i].AllowedIPs = slices.Clone(c.Peers[i].AllowedIPs)
		c.Peers[i].EndpointPool = slices.Clone(c.Peers[i].EndpointPool)
	}
	return c
}

// ValidatePeerIdentities is an offline consistency check, not activation authority.
func (c Config) ValidatePeerIdentities() (map[string]PeerConfig, error) {
	if len(c.Peers) == 0 {
		return nil, fmt.Errorf("at least one peer is required")
	}
	identity, err := profilePrivateIdentity(c.Interface.PrivateKey)
	if err != nil {
		return nil, err
	}
	index := make(map[string]PeerConfig, len(c.Peers))
	seenPrefixes := make(map[netip.Prefix]bool)
	for i, p := range c.Peers {
		if p.PublicKey == "" {
			return nil, fmt.Errorf("peer %d is missing PublicKey", i+1)
		}
		if err := validateProfilePeerIdentity(identity, p.PublicKey); err != nil {
			return nil, fmt.Errorf("peer %d: %w", i+1, err)
		}
		if len(p.AllowedIPs) == 0 {
			return nil, fmt.Errorf("peer %d is missing AllowedIPs", i+1)
		}
		if _, exists := index[p.PublicKey]; exists {
			return nil, fmt.Errorf("duplicate peer PublicKey in configuration")
		}
		for _, prefix := range p.AllowedIPs {
			if seenPrefixes[prefix] {
				return nil, fmt.Errorf("duplicate AllowedIPs prefix in configuration")
			}
			seenPrefixes[prefix] = true
		}
		index[p.PublicKey] = p
	}

	return index, nil
}
