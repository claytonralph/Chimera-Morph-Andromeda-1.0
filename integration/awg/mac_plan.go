// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"chimera.dev/platform"
)

// The parts of the macOS full tunnel that only decide and write text. What
// touches the system is in fulltunnel_darwin.go.

type macEndpoint struct {
	addr     netip.Addr
	port     uint16
	protocol string // udp or tcp
}

// macRules is the kill switch: only this computer itself, the tunnel, and the
// exact server addresses for programs of the administrator may pass. The rules
// keep no state, so they hold for connections that exist already, too.
func macRules(tunnel string, endpoints []macEndpoint, ipv6 bool) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("pass quick on lo0 all no state")
	// Without a network, the way to the server would lead into the tunnel
	// itself, and the tunnel would carry its own packets round and round.
	seen := map[netip.Addr]bool{}
	for _, e := range endpoints {
		if !seen[e.addr] {
			seen[e.addr] = true
			line("block drop out quick on %s %s from any to %s", tunnel, macFamily(e.addr), e.addr)
		}
	}
	line("pass quick on %s inet all no state", tunnel)
	if ipv6 {
		line("pass quick on %s inet6 all no state", tunnel)
	}
	for _, e := range endpoints {
		line("pass out quick %s proto %s from any to %s port %d user root no state", macFamily(e.addr), e.protocol, e.addr, e.port)
		line("pass in quick %s proto %s from %s port %d to any no state", macFamily(e.addr), e.protocol, e.addr, e.port)
	}
	// Getting an address from the network, and finding its router.
	line("pass out quick inet proto udp from any port 68 to any port 67 no state")
	line("pass in quick inet proto udp from any port 67 to any port 68 no state")
	line("pass out quick inet6 proto udp from any port 546 to any port 547 no state")
	line("pass in quick inet6 proto udp from any port 547 to any port 546 no state")
	for _, t := range []string{"routersol", "routeradv", "neighbrsol", "neighbradv"} {
		line("pass quick inet6 proto ipv6-icmp all icmp6-type %s no state", t)
	}
	// "This packet is too big" from a router on the way to the server.
	line("pass in quick inet proto icmp all icmp-type unreach code needfrag no state")
	line("pass in quick inet6 proto ipv6-icmp all icmp6-type toobig no state")
	line("block drop quick all")
	return b.String()
}

func macFamily(a netip.Addr) string {
	if a.Is6() {
		return "inet6"
	}
	return "inet"
}

// macRulesStand reports whether the packet filter shows a kill switch.
func macRulesStand(shown string) bool {
	return slices.ContainsFunc(strings.Split(shown, "\n"), func(l string) bool {
		return strings.Join(strings.Fields(l), " ") == "block drop quick all"
	})
}

var errMacNoAnchor = errors.New("the packet filter of this Mac does not use Apple's own rules (/etc/pf.conf), so the kill switch would not work; restore that file, then try again")

// macMainRules checks that the system's rules lead to Chimera's before they
// let anything pass.
func macMainRules(shown string) error {
	for _, l := range strings.Split(shown, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) >= 2 && f[0] == "anchor" && f[1] == `"com.apple/*"`:
			if len(f) > 2 && !slices.Equal(f[2:], []string{"all"}) {
				return errMacNoAnchor
			}
			return nil
		case len(f) > 0 && f[0] == "anchor", len(f) > 0 && f[0] == "pass" && slices.Contains(f, "quick"):
			return errMacNoAnchor
		}
	}
	return errMacNoAnchor
}

// macToken reads the number under which the packet filter was switched on for
// Chimera; giving it back lets the filter go off again if nobody else uses it.
func macToken(out string) string {
	_, rest, ok := strings.Cut(out, "Token :")
	if !ok {
		return ""
	}
	f := strings.Fields(rest)
	if len(f) == 0 || strings.Trim(f[0], "0123456789") != "" {
		return ""
	}
	return f[0]
}

// macDNSKey is Chimera's own entry in the system's settings store. It answers
// for every name, the user's settings stay untouched, and a restart of the
// computer forgets it.
const macDNSKey = "State:/Network/Service/chimera/DNS"

func macDNSCommands(servers []netip.Addr) string {
	var b strings.Builder
	b.WriteString("d.init\nd.add ServerAddresses *")
	for _, s := range servers {
		b.WriteString(" " + s.String())
	}
	b.WriteString("\nd.add SupplementalMatchDomains * \"\"\nset " + macDNSKey + "\nquit\n")
	return b.String()
}

func macDNSStands(shown string, servers []netip.Addr) bool {
	return !macKeyMissing(shown) && !slices.ContainsFunc(servers, func(s netip.Addr) bool {
		return !slices.Contains(strings.Fields(shown), s.String())
	})
}

// macNetwork is what the routing table says about the way out.
type macNetwork struct {
	v4, v6 platform.MacVia                // default routes; not valid without one
	hosts  map[netip.Addr]platform.MacVia // routes to single addresses
	halves map[netip.Prefix]string        // the tunnel's half-internet routes: interface
}

func (n macNetwork) wayFor(a netip.Addr) platform.MacVia {
	if a.Is6() {
		return n.v6
	}
	return n.v4
}

// macPins says how each server address has to be reached outside the tunnel.
// An address on the local network needs nothing: its route is closer than the
// tunnel's.
func macPins(endpoints []macEndpoint, n macNetwork, local []netip.Prefix) map[netip.Addr]platform.MacVia {
	pins := map[netip.Addr]platform.MacVia{}
	for _, e := range endpoints {
		via := n.wayFor(e.addr)
		onLink := slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Contains(e.addr) })
		if via.IsValid() && !onLink {
			pins[e.addr] = via
		}
	}
	return pins
}

// macPinChange compares the routes Chimera set with what is there and what is
// needed now: which to remove, and which to add.
func (n macNetwork) macPinChange(set, want map[netip.Addr]platform.MacVia) (drop, add []netip.Addr) {
	for a, via := range set {
		if now, there := n.hosts[a]; want[a] != via || !there || now != via {
			drop = append(drop, a)
		}
	}
	for a := range want {
		if _, ok := set[a]; !ok || slices.Contains(drop, a) {
			add = append(add, a)
		}
	}
	return drop, add
}

// lostHalves are the tunnel's routes that are not there, or lead elsewhere.
func (n macNetwork) lostHalves(routed []netip.Prefix, tunnel string) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(routed), func(p netip.Prefix) bool { return n.halves[p] == tunnel })
}

// macHalves are the tunnel's default routes, in two halves: more specific than
// the network's own default route, which stays as it is.
func macHalves(ipv6 bool) []netip.Prefix {
	h := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	if ipv6 {
		h = append(h, netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"))
	}
	return h
}

func macKeyMissing(shown string) bool { return strings.Contains(shown, "No such key") }
