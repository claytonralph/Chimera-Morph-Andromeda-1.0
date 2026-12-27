// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// IPv6 for the devices of the ordinary gateway, beside IPv4: the same rules,
// and NAT, because a server usually has one address and not a routed network
// to give away.

// Only the internet may be reached, as with IPv4: no private, local, special
// or tunnelled ranges (2002::/16 and 64:ff9b::/96 embed IPv4 addresses).
var ordinaryGatewayExcludedDestinations6 = [...]netip.Prefix{
	netip.MustParsePrefix("::/8"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// withIPv6Peers adds the rules for the devices' IPv6 tunnel addresses.
func withIPv6Peers(policy, tunnel, egress string, peers []netip.Addr) (string, error) {
	if len(peers) == 0 {
		return policy, nil
	}
	ordered := slices.Clone(peers)
	slices.SortFunc(ordered, netip.Addr.Compare)
	addresses := make([]string, len(ordered))
	for i, p := range ordered {
		if !p.Is6() || p.Is4In6() || p.Zone() != "" || !p.IsPrivate() || i > 0 && ordered[i-1] == p {
			return "", errors.New("gateway requires unique private IPv6 peer addresses")
		}
		addresses[i] = p.String()
	}
	set := "{ " + strings.Join(addresses, ", ") + " }"
	excluded := make([]string, len(ordinaryGatewayExcludedDestinations6))
	for i, p := range ordinaryGatewayExcludedDestinations6 {
		excluded[i] = p.String()
	}
	special := "{ " + strings.Join(excluded, ", ") + " }"
	input := fmt.Sprintf("add rule inet %s input iifname %q drop\n", gatewayTable, tunnel)
	forward := fmt.Sprintf("add rule inet %s forward iifname %q drop\n", gatewayTable, tunnel)
	if strings.Count(policy, input) != 1 || strings.Count(policy, forward) != 1 {
		return "", errors.New("unexpected gateway policy shape")
	}
	rule := func(chain, format string, args ...any) string {
		return fmt.Sprintf("add rule inet %s %s ", gatewayTable, chain) + fmt.Sprintf(format, args...) + "\n"
	}
	policy = strings.Replace(policy, input, rule("input", "iifname %q icmpv6 type echo-request accept", tunnel)+input, 1)
	policy = strings.Replace(policy, forward,
		rule("forward", "iifname %q ip6 daddr %s drop", tunnel, special)+
			rule("forward", "oifname %q ip6 saddr %s drop", tunnel, special)+
			rule("forward", "iifname %q oifname %q ip6 saddr %s ct state { new, established, related } accept", tunnel, egress, set)+
			rule("forward", "iifname %q oifname %q ip6 daddr %s ct state { established, related } accept", egress, tunnel, set)+
			forward, 1)
	return policy + rule("postrouting", "iifname %q oifname %q ip6 saddr %s masquerade", tunnel, egress, set), nil
}

const ipv6ConfPath = "/proc/sys/net/ipv6/conf"

// ipv6ForwardOps is the kernel's IPv6 settings directory.
type ipv6ForwardOps struct {
	read   func(name string) (string, error)
	write  func(name, value string) error
	links  func() ([]string, error)
	shared func() bool
}

func nativeIPv6ForwardOps(shared func() bool) ipv6ForwardOps {
	return ipv6ForwardOps{
		read: func(name string) (string, error) {
			b, err := os.ReadFile(filepath.Join(ipv6ConfPath, name))
			return strings.TrimSpace(string(b)), err
		},
		write: func(name, value string) error {
			return os.WriteFile(filepath.Join(ipv6ConfPath, name), []byte(value+"\n"), 0o644)
		},
		links: func() ([]string, error) {
			entries, err := os.ReadDir(ipv6ConfPath)
			var out []string
			for _, e := range entries {
				out = append(out, e.Name())
			}
			return out, err
		},
		shared: shared,
	}
}

// acquireIPv6Forwarding turns IPv6 forwarding on and returns how to undo it.
//
// Linux takes a forwarding machine for a router, and a router does not listen
// to other routers: a server that got its own IPv6 route from a router
// advertisement would lose it at once. accept_ra = 2 keeps such interfaces
// listening, so it is set first, and put back last.
func acquireIPv6Forwarding(ops ipv6ForwardOps) (func() error, error) {
	before, err := ops.read("all/forwarding")
	if err != nil {
		return nil, errors.New("this server has no IPv6")
	}
	if before == "1" {
		return func() error { return nil }, nil
	}
	links, err := ops.links()
	if err != nil {
		return nil, err
	}
	var listening []string
	undo := func() error {
		var errs []error
		for _, l := range listening {
			if err := ops.write(l+"/accept_ra", "1"); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	for _, l := range links {
		if l == "all" || l == "default" || l == "lo" {
			continue
		}
		if v, err := ops.read(l + "/accept_ra"); err != nil || v != "1" {
			continue
		}
		if err := ops.write(l+"/accept_ra", "2"); err != nil {
			return nil, errors.Join(err, undo())
		}
		listening = append(listening, l)
	}
	if err := ops.write("all/forwarding", "1"); err != nil {
		return nil, errors.Join(err, undo())
	}
	if v, err := ops.read("all/forwarding"); err != nil || v != "1" {
		return nil, errors.Join(errors.New("IPv6 forwarding not confirmed"), err, ops.write("all/forwarding", "0"), undo())
	}
	return func() error {
		if ops.shared != nil && ops.shared() {
			return nil // Docker or another VPN relies on it by now
		}
		if err := ops.write("all/forwarding", "0"); err != nil {
			return err
		}
		return undo()
	}, nil
}
