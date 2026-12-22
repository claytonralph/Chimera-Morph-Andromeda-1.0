//go:build linux

// SPDX-License-Identifier: Apache-2.0
package platform

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// IPv4GatewayPreflight checks observable prerequisites for an administrator-
// managed IPv4 gateway. It never writes sysctls, routes, firewall rules or DNS.
// Success does not establish NAT, filtering, policy routing, or WAN access.
func IPv4GatewayPreflight(tunnel, egress string) error {
	return inspectIPv4Gateway(tunnel, egress, os.ReadFile, func(name string) (net.Flags, []net.Addr, error) {
		i, err := net.InterfaceByName(name)
		if err != nil {
			return 0, nil, err
		}
		a, err := i.Addrs()
		return i.Flags, a, err
	})
}

func gatewayInterfaceName(name string) bool {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-", c)) {
			return false
		}
	}
	return true
}

func inspectIPv4Gateway(tunnel, egress string, read func(string) ([]byte, error), iface func(string) (net.Flags, []net.Addr, error)) error {
	if !gatewayInterfaceName(tunnel) || !gatewayInterfaceName(egress) || tunnel == egress || tunnel == "lo" || egress == "lo" {
		return errors.New("gateway requires distinct, valid Linux tunnel and egress interface names")
	}
	var failures []error
	flags, addrs, err := iface(egress)
	if err != nil {
		failures = append(failures, errors.New("configured egress interface is unavailable"))
	} else {
		if flags&net.FlagUp == 0 || flags&net.FlagLoopback != 0 {
			failures = append(failures, errors.New("egress interface must be up and non-loopback"))
		}
		usable := false
		for _, addr := range addrs {
			if addr == nil {
				continue
			}
			p, e := netip.ParsePrefix(addr.String())
			if e == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() && !p.Addr().IsLinkLocalUnicast() {
				usable = true
			}
		}
		if !usable {
			failures = append(failures, errors.New("egress interface has no usable IPv4 address"))
		}
	}
	for _, check := range []struct{ path, label string }{
		{"/proc/sys/net/ipv4/ip_forward", "global IPv4 forwarding"},
		{"/proc/sys/net/ipv4/conf/default/forwarding", "default interface IPv4 forwarding"},
		{"/proc/sys/net/ipv4/conf/" + egress + "/forwarding", "egress IPv4 forwarding"},
	} {
		b, e := read(check.path)
		if e != nil {
			failures = append(failures, fmt.Errorf("%s cannot be read", check.label))
		} else if strings.TrimSpace(string(b)) != "1" {
			failures = append(failures, fmt.Errorf("%s is not enabled", check.label))
		}
	}
	routes, err := read("/proc/net/route")
	if err != nil {
		failures = append(failures, errors.New("IPv4 main route table cannot be read"))
	} else if !mainIPv4DefaultListed(string(routes), egress) {
		failures = append(failures, errors.New("no active IPv4 default route listed on the selected egress"))
	}
	return errors.Join(failures...)
}

// /proc/net/route describes the main table, not a policy-routing decision.
func mainIPv4DefaultListed(routes, egress string) bool {
	s := bufio.NewScanner(strings.NewReader(routes))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 8 || f[0] != egress || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err == nil && flags&1 != 0 && flags&0x200 == 0 { // RTF_UP and not RTF_REJECT
			return true
		}
	}
	return false
}
