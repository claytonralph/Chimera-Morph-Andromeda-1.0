// SPDX-License-Identifier: Apache-2.0

// Relocated adapter profile validation.
package profilefields

import (
	core "chimera.dev/configengine/profile"
	qb "chimera.dev/quicbridge"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
)

// Managed carriers use one explicitly configured peer and authenticated
// carrier. No automatic direct fallback or host firewall claim is made.
type CarrierConfig = core.CarrierConfig

func setCarrier(c *CarrierConfig, key, value string) {
	switch key {
	case "chimeracarrier":
		c.Mode = strings.ToLower(value)
	case "carrierrole":
		c.Role = strings.ToLower(value)
	case "carrierlisten":
		c.Listen = value
	case "carrierremote":
		c.Remote = value
	case "carriertarget":
		c.Target = value
	case "carriercert":
		c.Cert = value
	case "carrierkey":
		c.Key = value
	case "carrierca":
		c.CA = value
	case "carrierservername":
		c.ServerName = value
	case "carrierpeerpin":
		c.PeerPin = value
	case "carrierpaths":
		c.Paths = strings.Split(value, ",")
	case "carrierpadding":
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "on", "true", "yes", "1":
			c.Padding = "on"
		case "off", "false", "no", "0":
			c.Padding = "off"
		default:
			c.Padding = "invalid"
		}
	case "carrierrelayports":
		c.RelayPorts = strings.Split(value, ",")
		for i := range c.RelayPorts {
			c.RelayPorts[i] = strings.TrimSpace(c.RelayPorts[i])
		}
	}
}

func CarrierAddr(raw string) (netip.AddrPort, error) {
	a, err := netip.ParseAddrPort(strings.TrimSpace(raw))
	if err != nil || a.Port() == 0 || a.Addr().Is4In6() || a.Addr().Zone() != "" || a.Addr().IsMulticast() {
		return netip.AddrPort{}, errors.New("carrier requires an explicit IP:port with nonzero port")
	}
	return a, nil
}

func CarrierRemote(cfg Config, raw string) error {
	a, err := CarrierAddr(raw)
	if err != nil || a.Addr().IsUnspecified() {
		return errors.New("invalid carrier remote IP:port")
	}
	// The outer connection must not be routed back through its own tunnel.
	for _, prefix := range cfg.Interface.Addresses {
		if prefix.Contains(a.Addr()) {
			return errors.New("carrier remote overlaps tunnel interface subnet")
		}
	}
	if cfg.Interface.AutoRoutes {
		for _, peer := range cfg.Peers {
			for _, prefix := range peer.AllowedIPs {
				// Full-tunnel defaults are routed with an exact endpoint exception.
				if DefaultLikePrefix(prefix) {
					continue
				}
				if prefix.Contains(a.Addr()) {
					return errors.New("carrier remote overlaps a tunnel route")
				}
			}
		}
	}
	return nil
}

func ValidateCarrierMode(cfg Config, allowTLSClient bool) error {
	c := cfg.Interface.Carrier
	if c.Padding != "" && c.Padding != "on" && c.Padding != "off" {
		return errors.New("CarrierPadding must be on or off")
	}
	if c.Padding == "on" && c.Mode != "tls" {
		return errors.New("CarrierPadding = on requires the TLS carrier")
	}
	if c.Mode == "" || c.Mode == "direct" {
		if c.Role+c.Listen+c.Remote+c.Target+c.Cert+c.Key+c.CA+c.ServerName+c.PeerPin != "" || len(c.Paths) != 0 || len(c.RelayPorts) != 0 {
			return errors.New("carrier options require a managed carrier")
		}
		return nil
	}
	if c.Mode == "tls" {
		_, err := ValidateTLSCarrier(cfg, allowTLSClient)
		return err
	}
	if c.Mode != "quic" && c.Mode != "http3" {
		return errors.New("ChimeraCarrier must be direct, quic, http3 or tls")
	}
	if c.Role != "client" && c.Role != "server" {
		return errors.New("CarrierRole must be client or server")
	}
	if len(cfg.Peers) != 1 || cfg.Interface.ListenPort == 0 {
		return errors.New("managed carrier requires exactly one peer and a fixed ListenPort")
	}
	// All managed carriers use explicit authenticated large-packet mode.
	limit := qb.MaxStreamPacket
	if c.Mode == "http3" {
		limit = qb.MASQUELargePacket
	}
	if cfg.Interface.MTU+80+int(cfg.Interface.ChimeraMaxPadding) > limit {
		return errors.New("tunnel MTU and padding exceed managed carrier packet ceiling")
	}
	listen, err := CarrierAddr(c.Listen)
	if err != nil {
		return err
	}
	if c.Cert == "" || c.Key == "" {
		return errors.New("managed carrier requires CarrierCert and CarrierKey")
	}
	if c.Role == "client" {
		if listen.Addr().String() != "127.0.0.1" || listen.Port() == cfg.Interface.ListenPort {
			return errors.New("client CarrierListen must be a distinct fixed IPv4 loopback port")
		}
		peer, err := CarrierAddr(cfg.Peers[0].Endpoint)
		if err != nil || peer != listen {
			return errors.New("client peer Endpoint must exactly match CarrierListen")
		}
		if c.Remote == "" {
			return errors.New("client requires CarrierRemote")
		}
		for _, remote := range strings.Split(c.Remote, ",") {
			if err := CarrierRemote(cfg, remote); err != nil {
				return err
			}
		}
	} else {
		if cfg.Peers[0].Endpoint != "" || c.Remote != "" {
			return errors.New("managed server requires no configured peer Endpoint or CarrierRemote")
		}
		if listen.Port() == cfg.Interface.ListenPort {
			return errors.New("carrier and backend UDP ports must differ")
		}
	}
	if len(c.Paths) != 0 || len(c.RelayPorts) != 0 || c.CA == "" || strings.Contains(c.Remote, ",") {
		return errors.New("QUIC/HTTP3 require one remote and CarrierCA, and no CarrierPaths or CarrierRelayPorts")
	}
	if c.Role == "client" {
		if c.ServerName == "" || c.PeerPin != "" {
			return errors.New("QUIC/HTTP3 client requires CarrierServerName and CA verification; CarrierPeerPin is server-only")
		}
		if c.Mode == "http3" {
			a, err := CarrierAddr(c.Target)
			if err != nil || !a.Addr().IsLoopback() {
				return errors.New("HTTP3 client requires a fixed loopback CarrierTarget on the server")
			}
		} else if c.Target != "" {
			return errors.New("CarrierTarget is HTTP3 client-only")
		}
	} else {
		if c.ServerName+c.Target != "" {
			return errors.New("server name and target are client-only")
		}
		if _, err := ParsePinList(c.PeerPin); err != nil {
			return errors.New("QUIC/HTTP3 server requires exact client certificate SHA256 pins")
		}
	}
	return nil
}

// ParsePinList parses a comma-separated list of 1..MaxAutopilotClients exact
// client certificate SHA-256 pins.
func ParsePinList(raw string) ([][32]byte, error) {
	var out [][32]byte
	seen := map[[32]byte]bool{}
	for _, f := range strings.Split(raw, ",") {
		pin, err := ParseCertificateFingerprint(strings.TrimPrefix(strings.TrimSpace(strings.ToLower(f)), "sha256:"))
		if err != nil {
			return nil, err
		}
		if !seen[pin] {
			seen[pin] = true
			out = append(out, pin)
		}
	}
	if len(out) == 0 || len(out) > MaxAutopilotClients {
		return nil, errors.New("1 to 64 client certificate pins required")
	}
	return out, nil
}

// ParseCertificateFingerprint parses one certificate SHA-256 fingerprint:
// 64 hexadecimal characters, not all zero.
func ParseCertificateFingerprint(v string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimSpace(v))
	if err != nil || len(b) != len(out) {
		return out, errors.New("certificate fingerprint must be 64 hexadecimal characters")
	}
	copy(out[:], b)
	if out == ([32]byte{}) {
		return out, errors.New("an all-zero certificate fingerprint is not allowed")
	}
	return out, nil
}
