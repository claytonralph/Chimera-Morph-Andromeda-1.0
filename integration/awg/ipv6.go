// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"chimera.dev/door"
)

// IPv6 goes through the tunnel when the profile has an IPv6 tunnel address and
// routes ::/0. Otherwise the kill switch blocks it. Separately, a server that
// has an IPv6 address can be reached over it (see pathReach).

func carriesIPv6(cfg Config) bool { return cfg.Model().CarriesIPv6() }

// withoutIPv6 is the profile for a computer that has IPv6 turned off: nothing
// there can use it, and configuring it would fail.
func withoutIPv6(cfg Config) Config {
	is6 := func(p netip.Prefix) bool { return p.Addr().Is6() }
	cfg.Interface.Addresses = slices.DeleteFunc(slices.Clone(cfg.Interface.Addresses), is6)
	cfg.Peers = slices.Clone(cfg.Peers)
	for i := range cfg.Peers {
		cfg.Peers[i].AllowedIPs = slices.DeleteFunc(slices.Clone(cfg.Peers[i].AllowedIPs), is6)
	}
	return cfg
}

// ipv6Note says in the log what happens to IPv6.
func ipv6Note(cfg Config) string {
	if carriesIPv6(cfg) {
		return "IPv6 default via VPN"
	}
	return "IPv6 blocked"
}

// usesIPv6 reports whether a profile asks for any IPv6 inside the tunnel.
func usesIPv6(cfg Config) bool {
	return slices.ContainsFunc(cfg.Interface.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
}

// pathReach tells which server addresses a network leads to right now, tunnel
// aside. Most networks have IPv4 only, some have IPv6 only. It asks the
// system's routing for a socket's source address and sends nothing.
type pathReach struct {
	tunnel []netip.Prefix
	dial   func(netip.AddrPort) (netip.Addr, error) // tests replace it

	mu   sync.Mutex
	seen map[netip.AddrPort]reached
}

type reached struct {
	ok bool
	at time.Time
}

const reachFresh = time.Second

func newPathReach(cfg Config) *pathReach {
	return &pathReach{tunnel: cfg.Interface.Addresses, dial: sourceFor}
}

// sourceFor is the local address the system would use towards a destination.
func sourceFor(to netip.AddrPort) (netip.Addr, error) {
	c, err := (&net.Dialer{Control: door.OutsideControl}).Dial("udp", to.String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

func (r *pathReach) usable(to netip.AddrPort) bool {
	if r == nil || !to.IsValid() {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.seen[to]; ok && time.Since(s.at) < reachFresh {
		return s.ok
	}
	src, err := r.dial(to)
	ok := err == nil && src.IsValid() && !src.IsLinkLocalUnicast()
	for _, p := range r.tunnel {
		ok = ok && p.Addr() != src
	}
	if r.seen == nil {
		r.seen = map[netip.AddrPort]reached{}
	}
	r.seen[to] = reached{ok, time.Now()}
	return ok
}

// forget makes the next questions look again.
func (r *pathReach) forget() {
	if r != nil {
		r.mu.Lock()
		r.seen = nil
		r.mu.Unlock()
	}
}

// liveAddrs are the server's addresses this network leads to. When that says
// none, the answer cannot be trusted and all of them stay in play. A server
// with IPv4 only is never asked about.
func (r *autopilotRun) liveAddrs() []netip.Addr {
	if !slices.ContainsFunc(r.addrs, netip.Addr.Is6) {
		return r.addrs
	}
	var out []netip.Addr
	for _, a := range r.addrs {
		if r.reach.usable(r.directAt(a)) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return r.addrs
	}
	return out
}

// directAt is the first direct endpoint on a server address.
func (r *autopilotRun) directAt(a netip.Addr) netip.AddrPort {
	for _, e := range r.pool {
		if ap, err := netip.ParseAddrPort(e); err == nil && ap.Addr() == a {
			return ap
		}
	}
	return netip.AddrPort{}
}

// nextDirect is the next direct endpoint this network leads to, or the same one.
func (r *autopilotRun) nextDirect(at int) int {
	live := r.liveAddrs()
	for i := 1; i < len(r.pool); i++ {
		if n := (at + i) % len(r.pool); slices.Contains(live, endpointAddr(r.pool[n])) {
			return n
		}
	}
	return at
}
