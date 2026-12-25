// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"chimera.dev/awgadapter/configcompat/profile"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"chimera.dev/platform"
)

// windowsFullTunnelOwnerAvailable reports whether a Windows kill-switch owner
// exists: Chimera's WFP filter session or the installed firewall lockdown
// script. It is replaced on Windows; elsewhere there is no Windows owner.
var windowsFullTunnelOwnerAvailable = func() bool { return false }

func resolveTransportIP(host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("cannot resolve transport host %q before enabling the kill switch", host)
	}
	return ips[0].Unmap(), nil
}

// windowsFullTunnelEndpoints resolves the outer transport destinations to
// literal IPv4 addresses BEFORE the barrier blocks host DNS. The Windows owner
// supports the in-process direct transport only: managed carriers run as
// separate executables that the firewall allowlist does not cover.
func windowsFullTunnelEndpoints(cfg Config, resolve func(string) (netip.Addr, error)) ([]platform.WindowsTransportEndpoint, []netip.Addr, error) {
	if m := cfg.Interface.Carrier.Mode; m != "" && m != "direct" {
		return nil, nil, fmt.Errorf("Windows full tunnel supports the direct transport only (carrier %q)", m)
	}
	var out []platform.WindowsTransportEndpoint
	seen := map[string]bool{}
	for _, t := range fullTunnelTargets(cfg) {
		ip, err := resolve(t.host)
		if err != nil {
			return nil, nil, err
		}
		if t.spare && !ip.Is4() {
			continue
		}
		if !ip.Is4() {
			return nil, nil, fmt.Errorf("full tunnel needs an IPv4 transport endpoint, got %s", ip)
		}
		port, err := strconv.Atoi(t.port)
		if err != nil || port < 1 || port > 65535 {
			return nil, nil, fmt.Errorf("invalid transport port %q", t.port)
		}
		k := fmt.Sprintf("%s/%d/%s", ip, port, t.protocol)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, platform.WindowsTransportEndpoint{IP: ip, Protocol: t.protocol, Port: uint16(port)})
	}
	if len(out) == 0 {
		return nil, nil, errors.New("full tunnel requires at least one outer transport endpoint")
	}
	var dns []netip.Addr
	for _, d := range cfg.Interface.DNS {
		if d.Is4() {
			dns = append(dns, d)
		}
	}
	if len(dns) > 4 {
		// Never drop resolvers silently: the profile parser allows 16, but
		// the Windows owner applies and verifies at most four.
		return nil, nil, fmt.Errorf("Windows full tunnel supports at most 4 VPN DNS servers; the profile lists %d", len(dns))
	}
	return out, dns, nil
}

func fullTunnelRequested(cfg Config) bool { return profile.ProfileRequestsFullTunnel(cfg) }

// Do not allocate native Windows resources for a default-route client when
// no protected full-tunnel owner exists. Preserve the existing Linux and
// separately preconfigured ownership paths. When the owner is installed, the
// profile must still be one it can protect (direct IPv4 transport).
func validateNativeFullTunnelPlatform(goos string, preconfigured bool, cfg Config) error {
	if goos == "windows" && !preconfigured && cfg.Interface.Carrier.Role != "server" && fullTunnelRequested(cfg) {
		if !windowsFullTunnelOwnerAvailable() {
			return errors.New("Windows IPv4 full tunnel unavailable: no kill switch owner (Windows Filtering Platform unavailable and Set-ChimeraLockdown.ps1 not installed beside chimera.exe)")
		}
		if m := cfg.Interface.Carrier.Mode; m != "" && m != "direct" {
			return fmt.Errorf("Windows IPv4 full tunnel supports the direct transport only (carrier %q)", m)
		}
	}
	return nil
}

// fullTunnelTransport lists the exact outer transport endpoints the client
// must still reach on the physical network: the direct peer endpoints or the
// managed carrier's remote addresses. Protocols follow the carrier.
type transportTarget struct {
	host     string
	port     string
	protocol string
	// spare marks an EndpointPool entry: the kill switch must let the client
	// reach it so mobility can fail over, but a spare the IPv4-only full
	// tunnel cannot carry (an IPv6 literal) is skipped instead of failing.
	spare bool
}

func fullTunnelTargets(cfg Config) []transportTarget {
	var out []transportTarget
	addTarget := func(raw, protocol string, spare bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		i := strings.LastIndex(raw, ":")
		if i <= 0 {
			return
		}
		host := strings.Trim(raw[:i], "[]")
		out = append(out, transportTarget{host: host, port: raw[i+1:], protocol: protocol, spare: spare})
	}
	add := func(raw, protocol string) { addTarget(raw, protocol, false) }
	c := cfg.Interface.Carrier
	switch c.Mode {
	case "", "direct":
		for _, p := range cfg.Peers {
			add(p.Endpoint, "udp")
			for _, spare := range p.EndpointPool {
				addTarget(spare, "udp", true)
			}
		}
	case "quic", "http3":
		for _, r := range strings.Split(c.Remote, ",") {
			add(r, "udp")
		}
	case "tls":
		add(c.Remote, "tcp")
	}
	// Autopilot may move to any of its transports while the kill switch is
	// on, so each of them is an allowed outer destination from the start.
	if a := cfg.Interface.Autopilot; a.Enabled && len(a.ClientPins) == 0 && len(cfg.Peers) != 0 {
		for _, t := range []struct{ remote, protocol string }{{a.QUIC, "udp"}, {a.HTTP3, "udp"}, {a.TLS, "tcp"}} {
			addTarget(t.remote, t.protocol, true)
			for _, addr := range pathAddrs(append([]string{cfg.Peers[0].Endpoint}, cfg.Peers[0].EndpointPool...)) {
				if other := atAddr(t.remote, addr); t.remote != "" && other != t.remote {
					addTarget(other, t.protocol, true)
				}
			}
		}
	}
	return out
}
