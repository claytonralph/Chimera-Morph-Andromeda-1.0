// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"time"
)

// autopilotProbe proves the tunnel works in both directions. Handshake and
// byte counters are not enough: when a censor drops only our direction, the
// server keeps retrying its handshake towards us, our counters keep moving
// and our handshake time even refreshes, yet nothing gets through. A reply
// from the server's tunnel address that is delivered into our TUN device is
// authenticated traffic that made the full round trip.
//
// The probe is an ICMP echo to the server's tunnel address (every kernel
// answers it), sent only when no other traffic arrived since the last look.
// Where raw ICMP is not permitted it falls back to a tiny DNS query to the
// same address (the server's VPN DNS relay answers it in full-tunnel mode).
// autopilotProbeResult is one completed probe.
type autopilotProbeResult struct {
	rtt  time.Duration
	lost bool
}

// autopilotProbeTarget picks the server's tunnel address: an exact /32 route
// inside the tunnel network, else a VPN DNS server inside it, else the
// network's first host.
func autopilotProbeTarget(cfg Config) netip.Addr {
	var tunnel netip.Prefix
	for _, a := range cfg.Interface.Addresses {
		if a.Addr().Is4() {
			tunnel = a.Masked()
			break
		}
	}
	if !tunnel.IsValid() {
		return netip.Addr{}
	}
	for _, p := range cfg.Peers {
		for _, r := range p.AllowedIPs {
			if r.Bits() == 32 && tunnel.Contains(r.Addr()) {
				return r.Addr()
			}
		}
	}
	for _, d := range cfg.Interface.DNS {
		if tunnel.Contains(d) {
			return d
		}
	}
	return tunnel.Addr().Next()
}
