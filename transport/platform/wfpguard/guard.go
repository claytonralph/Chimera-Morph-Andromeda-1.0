// SPDX-License-Identifier: Apache-2.0

// Package wfpguard is Chimera's Windows kill switch, built on the Windows
// Filtering Platform (WFP) instead of Windows Firewall profiles.
//
// The full-tunnel owner (integration/awg, Windows) uses it as the kill switch
// when the installed Windows Firewall lockdown script is not present. Its
// permits remain overridable by administrator policy.
//
// The filters outlive chimera.exe: if it crashes or is killed, the internet
// stays blocked until Chimera connects again, Clear is called ("Restore
// internet" or `chimera.exe recover`), or Windows is restarted. They are not
// marked persistent, so a restart always clears them. Every object has a fixed
// key, so a later process can find and remove exactly what an earlier one left.
package wfpguard

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrInUse means a running Chimera process owns the kill switch.
var ErrInUse = errors.New("another running Chimera owns the kill switch")

// MaxEndpoints covers a server with four addresses: 17 direct endpoints and
// three other transports on each.
const MaxEndpoints = 68

// Endpoint is one outer transport destination chimera.exe may reach.
type Endpoint struct {
	IP       netip.Addr
	Port     uint16
	Protocol string // "udp" or "tcp"
}

// Config describes one guard installation.
type Config struct {
	// TunnelLUID is the NET_LUID of the VPN tunnel adapter.
	TunnelLUID uint64
	// Program is the absolute path of the executable that sends transport
	// packets (chimera.exe). Only it receives the endpoint permit.
	Program   string
	Endpoints []Endpoint
}

// Validate rejects anything that would install a weaker policy than asked.
func (c Config) Validate() error {
	if c.TunnelLUID == 0 {
		return errors.New("tunnel adapter LUID required")
	}
	if c.Program == "" {
		return errors.New("transport program path required")
	}
	if len(c.Endpoints) == 0 || len(c.Endpoints) > MaxEndpoints {
		return fmt.Errorf("1 to %d transport endpoints required", MaxEndpoints)
	}
	for _, e := range c.Endpoints {
		if !e.IP.IsGlobalUnicast() || e.IP.Is4In6() || e.IP.Zone() != "" {
			return fmt.Errorf("transport endpoint %s must be a unicast address", e.IP)
		}
		if e.Port == 0 || (e.Protocol != "udp" && e.Protocol != "tcp") {
			return fmt.Errorf("invalid transport endpoint %s/%s/%d", e.IP, e.Protocol, e.Port)
		}
	}
	return nil
}
