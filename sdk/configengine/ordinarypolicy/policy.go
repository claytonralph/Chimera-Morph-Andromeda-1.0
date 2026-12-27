// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
// Package ordinarypolicy owns ordinary-session admission independently of
// backend configuration grammar, key material and native tunnel execution.
package ordinarypolicy

import (
	"errors"
	"net/netip"
)

// Profile is a read-only projection of an already parsed, validated profile.
// It contains no credentials, backend-specific syntax or resource authority.
// The caller must project all requested features before admission.
type Profile struct {
	AutoRoutes        bool
	PacketMark        bool
	DNSRequested      bool
	BackendExtensions bool
	NonDirectCarrier  bool
	// AdvancedExecution and AdvisoryEngines report requested Chimera engines.
	// They are admitted in every ordinary scope since 1.0: the engines run in
	// Chimera Core and never widen route, DNS or firewall ownership.
	AdvancedExecution bool
	AdvisoryEngines   bool
	PQRequested       bool
	Addresses         []netip.Prefix
	Peers             []Peer
}

type Peer struct {
	Endpoint string
	Routes   []netip.Prefix
}

// ValidateForeground retains the existing Linux ordinary foreground scope.
// It never grants protected-session or native execution authority.
func ValidateForeground(p Profile) error {
	if RequestsFullTunnel(p) {
		return ValidateFullTunnel(p, false)
	}
	if !p.AutoRoutes || p.PacketMark || p.DNSRequested || p.BackendExtensions || p.NonDirectCarrier || p.PQRequested || len(p.Addresses) == 0 || len(p.Peers) == 0 {
		return errors.New("foreground session supports ordinary direct split-tunnel profiles only")
	}
	for _, a := range p.Addresses {
		if !a.IsValid() || a.Bits() == 0 || !a.Addr().IsGlobalUnicast() {
			return errors.New("invalid ordinary tunnel address")
		}
	}
	for _, peer := range p.Peers {
		if len(peer.Routes) == 0 {
			return errors.New("ordinary peer selector required")
		}
		for _, route := range peer.Routes {
			if !route.IsValid() || route.Bits() < 2 {
				return errors.New("full-tunnel selector is not supported in ordinary foreground mode")
			}
		}
	}
	return nil
}

// ValidatePrivateIPv4 retains the existing ordinary Windows scope. PQ is
// admitted only when the caller already owns an explicitly enabled PQ runtime.
func ValidatePrivateIPv4(p Profile, allowPQ bool) error {
	if RequestsFullTunnel(p) {
		return ValidateFullTunnel(p, allowPQ)
	}
	if !p.AutoRoutes || p.PacketMark || p.DNSRequested || p.BackendExtensions || p.NonDirectCarrier || (p.PQRequested && !allowPQ) || len(p.Addresses) == 0 || len(p.Peers) == 0 {
		return errors.New("Windows ordinary-session requires a direct private IPv4 split-tunnel profile without protection requests")
	}
	return ValidatePrivateIPv4Routes(p)
}

// ValidatePrivateIPv4Routes refuses DNS-dependent endpoints and any endpoint
// overlap with interface or peer routes. Parsing does not grant network access.
func ValidatePrivateIPv4Routes(p Profile) error {
	var routes []netip.Prefix
	for _, a := range p.Addresses {
		if !privateIPv4Prefix(a) || !a.Addr().IsGlobalUnicast() {
			return errors.New("private IPv4 tunnel address required")
		}
		routes = append(routes, a.Masked())
	}
	for _, peer := range p.Peers {
		if peer.Endpoint == "" || len(peer.Routes) == 0 {
			return errors.New("explicit peer endpoint and private routes required")
		}
		for _, route := range peer.Routes {
			if !privateIPv4Prefix(route) {
				return errors.New("only private IPv4 peer routes supported")
			}
			routes = append(routes, route.Masked())
		}
	}
	for _, peer := range p.Peers {
		endpoint, err := netip.ParseAddrPort(peer.Endpoint)
		if err != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsGlobalUnicast() || endpoint.Port() == 0 {
			return errors.New("ordinary IPv4 session requires an explicit unicast IPv4 peer endpoint")
		}
		for _, route := range routes {
			if route.Contains(endpoint.Addr()) {
				return errors.New("peer endpoint overlaps a tunnel route; choose a non-overlapping private network")
			}
		}
	}
	return nil
}

func privateIPv4Prefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() {
		return false
	}
	for _, block := range []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")} {
		if p.Bits() >= block.Bits() && block.Contains(p.Masked().Addr()) {
			return true
		}
	}
	return false
}

// Startup is local readback evidence, not proof of peer authentication or
// remote delivery. It is intentionally independent of backend status types.
type Startup struct {
	Active, CarrierRunning, CarrierStopped, Direct bool
	FullTunnel, KillSwitch, ContinuousPQ, Failed   bool
}

func ConfirmStartup(s Startup, allowPQ bool) error {
	// A full tunnel is confirmed only together with its kill switch, and a
	// kill switch only with a full tunnel.
	if !s.Active || !s.CarrierRunning || s.CarrierStopped || !s.Direct || s.FullTunnel != s.KillSwitch || (s.ContinuousPQ && !allowPQ) || s.Failed {
		return errors.New("ordinary VPN backend startup not confirmed")
	}
	return nil
}

// RequestsFullTunnel reports whether a peer selects the IPv4 default route.
func RequestsFullTunnel(p Profile) bool {
	for _, peer := range p.Peers {
		for _, r := range peer.Routes {
			if r.IsValid() && r.Addr().Is4() && r.Bits() == 0 {
				return true
			}
		}
	}
	return false
}

// ValidateFullTunnel admits the ordinary IPv4 full tunnel: all IPv4 traffic
// and DNS go through one direct peer, and the platform installs its kill
// switch (nftables on Linux, WFP on Windows) before routes and DNS change.
// IPv6 goes through the tunnel as well when the peer routes ::/0 and there is
// an IPv6 tunnel address; otherwise that kill switch blocks it. Refused are
// carriers whose separate processes the kill switch cannot cover, packet marks
// and backend obfuscation extensions.
func ValidateFullTunnel(p Profile, allowPQ bool) error {
	if !p.AutoRoutes || p.PacketMark || p.BackendExtensions || p.NonDirectCarrier || (p.PQRequested && !allowPQ) {
		return errors.New("full tunnel supports direct ordinary profiles with automatic routes only")
	}
	if !p.DNSRequested {
		return errors.New("full tunnel requires VPN DNS (DNS = ...) so name lookups cannot leak")
	}
	if len(p.Addresses) == 0 || len(p.Peers) != 1 {
		return errors.New("full tunnel requires a tunnel address and exactly one peer")
	}
	v4, v6 := false, false
	for _, a := range p.Addresses {
		switch {
		case privateIPv4Prefix(a) && a.Addr().IsGlobalUnicast():
			v4 = true
		case a.Addr().Is6() && a.Addr().IsPrivate():
			v6 = true
		default:
			return errors.New("full tunnel requires private tunnel addresses")
		}
	}
	if !v4 {
		return errors.New("full tunnel requires a private IPv4 tunnel address")
	}
	peer := p.Peers[0]
	for _, r := range peer.Routes {
		if !r.IsValid() || r.Bits() != 0 {
			return errors.New("full tunnel peer must route exactly 0.0.0.0/0, and ::/0 to include IPv6")
		}
		if r.Addr().Is6() && !v6 {
			return errors.New("::/0 requires an IPv6 tunnel address")
		}
	}
	endpoint, err := netip.ParseAddrPort(peer.Endpoint)
	if err != nil || endpoint.Addr().Is4In6() || endpoint.Addr().Zone() != "" || !endpoint.Addr().IsGlobalUnicast() || endpoint.Port() == 0 {
		return errors.New("full tunnel requires an explicit unicast peer endpoint")
	}
	for _, a := range p.Addresses {
		if a.Masked().Contains(endpoint.Addr()) {
			return errors.New("peer endpoint overlaps the tunnel network")
		}
	}
	return nil
}
