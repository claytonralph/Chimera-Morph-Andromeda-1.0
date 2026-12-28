// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"syscall"

	"chimera.dev/platform"
	"golang.org/x/net/route"
)

// readMacNetwork reads the routing table from the system itself, without
// starting a program, because it is looked at every two seconds.
func readMacNetwork() (macNetwork, error) {
	out := macNetwork{hosts: map[netip.Addr]platform.MacVia{}, halves: map[netip.Prefix]string{}}
	raw, err := route.FetchRIB(syscall.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return out, fmt.Errorf("read the routing table: %w", err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return out, fmt.Errorf("read the routing table: %w", err)
	}
	names := map[int]string{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, i := range ifaces {
			names[i.Index] = i.Name
		}
	}
	for _, m := range msgs {
		r, ok := m.(*route.RouteMessage)
		if !ok || r.Flags&syscall.RTF_UP == 0 || r.Flags&(syscall.RTF_IFSCOPE|syscall.RTF_REJECT|syscall.RTF_BLACKHOLE|syscall.RTF_LLINFO|syscall.RTF_WASCLONED) != 0 {
			continue // for one interface only, or not a way to anywhere
		}
		name := names[r.Index]
		to, ok := macRouteTo(r)
		if !ok || name == "" {
			continue
		}
		via := platform.MacVia{Interface: name, Router: macRouter(r, name)}
		switch {
		case to.IsSingleIP():
			out.hosts[to.Addr()] = via
		case to.Bits() == 1:
			out.halves[to] = name
		case to.Bits() == 0 && to.Addr().Is4() && !out.v4.IsValid():
			out.v4 = via
		case to.Bits() == 0 && to.Addr().Is6() && !out.v6.IsValid():
			out.v6 = via
		}
	}
	return out, nil
}

func macRouteTo(r *route.RouteMessage) (netip.Prefix, bool) {
	if len(r.Addrs) <= syscall.RTAX_NETMASK {
		return netip.Prefix{}, false
	}
	a, ok := macAddr(r.Addrs[syscall.RTAX_DST], "")
	if !ok {
		return netip.Prefix{}, false
	}
	n := a.BitLen()
	if r.Flags&syscall.RTF_HOST == 0 {
		n = 0
		if mask, ok := macAddr(r.Addrs[syscall.RTAX_NETMASK], ""); ok {
			for _, b := range mask.AsSlice() {
				n += bits.OnesCount8(b)
			}
		}
	}
	return netip.PrefixFrom(a, n), true
}

// macRouter is not valid for a route that leads straight out.
func macRouter(r *route.RouteMessage, iface string) netip.Addr {
	if r.Flags&syscall.RTF_GATEWAY == 0 || len(r.Addrs) <= syscall.RTAX_GATEWAY {
		return netip.Addr{}
	}
	a, _ := macAddr(r.Addrs[syscall.RTAX_GATEWAY], iface)
	return a
}

func macAddr(a route.Addr, iface string) (netip.Addr, bool) {
	switch a := a.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP), true
	case *route.Inet6Addr:
		ip := netip.AddrFrom16(a.IP)
		if ip.IsLinkLocalUnicast() && iface != "" {
			ip = ip.WithZone(iface)
		}
		return ip, true
	}
	return netip.Addr{}, false
}

const currentNetworkIdentitySupported = true

// currentNetworkIdentity names the network by its router: the address and,
// when known, the hardware address.
func currentNetworkIdentity() (gateway, mac string) {
	n, err := readMacNetwork()
	if err != nil {
		return "", ""
	}
	via := n.v4
	if !via.IsValid() {
		via = n.v6
	}
	if !via.Router.IsValid() {
		return via.Interface, "" // a mobile stick has no router
	}
	if via.Router.Is6() {
		return via.Router.String(), ""
	}
	raw, err := route.FetchRIB(syscall.AF_INET, syscall.NET_RT_FLAGS, syscall.RTF_LLINFO)
	if err != nil {
		return via.Router.String(), ""
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return via.Router.String(), ""
	}
	for _, m := range msgs {
		r, ok := m.(*route.RouteMessage)
		if !ok || len(r.Addrs) <= syscall.RTAX_GATEWAY {
			continue
		}
		if a, ok := macAddr(r.Addrs[syscall.RTAX_DST], ""); !ok || a != via.Router {
			continue
		}
		if l, ok := r.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr); ok && len(l.Addr) == 6 {
			return via.Router.String(), net.HardwareAddr(l.Addr).String()
		}
	}
	return via.Router.String(), ""
}
