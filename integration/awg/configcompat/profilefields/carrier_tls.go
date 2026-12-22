// SPDX-License-Identifier: Apache-2.0

// Relocated compatibility validation.
package profilefields

import (
	tb "chimera.dev/tlsbridge"
	"errors"
	"net"
	"net/netip"
	"strings"
)

// ValidateTLSCarrier returns the local UDP relay endpoints. A TLS client is
// admitted only where the caller runs its relay (allowClient): the app's
// session and Autopilot do.
func ValidateTLSCarrier(cfg Config, allowClient bool) ([]tb.Endpoint, error) {
	c := cfg.Interface.Carrier
	fail := func(message string) ([]tb.Endpoint, error) { return nil, errors.New(message) }
	if c.Mode != "tls" || len(cfg.Peers) != 1 || cfg.Interface.ListenPort == 0 ||
		c.Cert == "" || c.Key == "" || c.CA == "" {
		return fail("TLS carrier requires one peer, fixed backend port and explicit certificate, key and CA")
	}
	if cfg.Interface.MTU <= 0 || uint64(cfg.Interface.MTU)+80+uint64(cfg.Interface.ChimeraMaxPadding) > tb.MaxPacket {
		return fail("TLS carrier MTU and padding exceed packet ceiling")
	}
	switch c.Role {
	case "client":
		if !allowClient {
			return fail("TLS client carrier not available here")
		}
		if c.ServerName == "" || c.PeerPin != "" || c.Target != "" || len(c.Paths) != 0 ||
			len(c.RelayPorts) < 2 || len(c.RelayPorts) > 16 || strings.Contains(c.Remote, ",") {
			return fail("TLS client requires server name, one remote and 2..16 relay ports")
		}
		ports := make([]tb.Endpoint, 0, len(c.RelayPorts))
		seen := map[netip.AddrPort]bool{}
		for _, raw := range c.RelayPorts {
			a, err := CarrierAddr(raw)
			if err != nil || a.Addr().String() != "127.0.0.1" ||
				a.Port() == cfg.Interface.ListenPort || seen[a] {
				return fail("TLS relay ports must be distinct IPv4 loopback ports separate from the backend")
			}
			seen[a] = true
			backend := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), cfg.Interface.ListenPort)
			ports = append(ports, tb.Endpoint{Local: *net.UDPAddrFromAddrPort(a), Peer: *net.UDPAddrFromAddrPort(backend)})
		}
		listen, err := CarrierAddr(c.Listen)
		peer, peerErr := CarrierAddr(cfg.Peers[0].Endpoint)
		if err != nil || peerErr != nil || listen != ports[0].Local.AddrPort() || peer != listen {
			return fail("CarrierListen and client peer Endpoint must match the first TLS relay port")
		}
		remote, err := CarrierAddr(c.Remote)
		if err != nil || !remote.Addr().IsGlobalUnicast() || remote.Addr().IsLoopback() || remote.Addr().IsUnspecified() {
			return fail("TLS client requires one literal unicast outer TCP endpoint")
		}
		if err := CarrierRemote(cfg, c.Remote); err != nil {
			return nil, err
		}
		return ports, nil
	case "server":
		if c.Remote != "" || c.ServerName != "" || c.Target != "" || len(c.Paths) != 0 ||
			len(c.RelayPorts) > 1 || cfg.Peers[0].Endpoint != "" {
			return fail("TLS server requires no remote, peer endpoint, target, paths or client relay pool")
		}
		// One optional loopback relay port: the local UDP source for the
		// relayed session (default: the TCP listen port number), needed when
		// another service holds that UDP port, such as HTTP/3 on 443.
		if len(c.RelayPorts) == 1 {
			a, err := CarrierAddr(c.RelayPorts[0])
			if err != nil || a.Addr().String() != "127.0.0.1" || a.Port() == cfg.Interface.ListenPort {
				return fail("TLS server relay port must be one IPv4 loopback port separate from the backend")
			}
		}
		listen, err := CarrierAddr(c.Listen)
		if err != nil || listen.Port() == cfg.Interface.ListenPort {
			return fail("TLS server TCP listen port must differ from backend UDP port")
		}
		if _, err := ParsePinList(c.PeerPin); err != nil {
			return fail("TLS server requires exact client certificate SHA256 pins")
		}
		return nil, nil
	default:
		return fail("TLS CarrierRole must be client or server")
	}
}
