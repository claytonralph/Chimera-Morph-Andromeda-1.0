//go:build linux

// SPDX-License-Identifier: Apache-2.0
package main

import (
	coreprofile "chimera.dev/configengine/profile"
	"chimera.dev/platform"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// Internet gateway (NAT) for VPN clients. Installs the reviewed ordinary
// gateway policy (platform.IPv4GatewayPolicy) for every enrolled peer /32,
// with in-tunnel access to this server's own ICMP, DNS and PQ control port,
// enables IPv4 forwarding, and reverses both when the session ends.

var errGatewayCleanupIncomplete = platform.ErrGatewayCleanupIncomplete

// Observation mode is administrator-owned and must never install NAT.
func shouldInstallGateway(observe bool, egress string) bool { return !observe && egress != "off" }

// An explicitly requested gateway must not silently become a split tunnel.
// Implicit auto retains its historical best-effort behavior only after clean failure.
func gatewayStartupMustStop(explicit bool, err error) bool {
	return err != nil && (explicit || errors.Is(err, errGatewayCleanupIncomplete))
}

func gatewayPeers(cfg coreprofile.Config) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, p := range cfg.Peers {
		for _, prefix := range p.AllowedIPs {
			a := prefix.Addr()
			if prefix.Bits() == 32 && a.Is4() && a.IsGlobalUnicast() && !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// gatewayPeers6 lists the devices' IPv6 tunnel addresses.
func gatewayPeers6(cfg coreprofile.Config) []netip.Addr {
	var out []netip.Addr
	for _, p := range cfg.Peers {
		for _, prefix := range p.AllowedIPs {
			if a := prefix.Addr(); prefix.Bits() == 128 && a.Is6() && a.IsPrivate() && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

func pqControlPort(cfg coreprofile.Config) uint16 {
	if !cfg.Interface.ChimeraPQ {
		return 0
	}
	a, err := netip.ParseAddrPort(cfg.Interface.PQ.Control)
	if err != nil {
		return 0
	}
	return a.Port()
}

// installGateway returns a cleanup that removes the table and restores the
// previous forwarding setting.
func installGateway(cfg coreprofile.Config, tunnel, egress string, enduranceProbe bool) (func() error, error) {
	if egress == "" || egress == "auto" {
		e, err := platform.DefaultIPv4GatewayEgress()
		if err != nil {
			return nil, err
		}
		egress = e
	}
	peers := gatewayPeers(cfg)
	ports := []uint16{pqControlPort(cfg)}
	if enduranceProbe {
		ports = append(ports, enduranceProbePort)
	}
	peers6 := gatewayPeers6(cfg)
	cleanup, noIPv6, err := platform.AcquireOrdinaryGateway(tunnel, egress, peers, peers6, ports...)
	if err != nil {
		return nil, err
	}
	logGateway("Internet gateway active: %d client address(es) NAT through %s", len(peers), egress)
	if noIPv6 != nil {
		logGateway("IPv6 for the devices is off: %v", noIPv6)
	} else if len(peers6) > 0 {
		logGateway("IPv6 for %d device(s) through %s as well", len(peers6), egress)
	}
	// The gateway admits DNS from clients; answer it on the tunnel address.
	var tunnelAddrs []netip.Addr
	for _, p := range cfg.Interface.Addresses {
		if p.Addr().Is4() {
			tunnelAddrs = append(tunnelAddrs, p.Addr())
		}
	}
	var relay *tunnelDNS
	if ups, err := systemResolvers(resolvConfForRelay, tunnelAddrs); err != nil {
		logGateway("VPN DNS relay not started (%v); clients must use a public resolver in their profile DNS", err)
	} else if relay, err = startTunnelDNS(tunnelAddrs, ups); err != nil {
		logGateway("VPN DNS relay not started (%v); clients must use a public resolver in their profile DNS", err)
	} else {
		logGateway("VPN DNS relay active on the tunnel address(es) via %d system resolver(s)", len(ups))
	}
	return func() error {
		var errs []error
		if relay != nil {
			if err := relay.Close(); err != nil {
				errs = append(errs, fmt.Errorf("stop VPN DNS relay: %w", err))
			}
		}
		if err := cleanup(); err != nil {
			errs = append(errs, err)
		}
		if err := errors.Join(errs...); err != nil {
			return errors.Join(errGatewayCleanupIncomplete, err)
		}
		return nil
	}, nil
}

var logGateway = func(format string, args ...any) {}
