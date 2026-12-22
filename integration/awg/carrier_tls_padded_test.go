// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"fmt"
	"net"
	"testing"
)

func localNonLoopbackIPv4(t *testing.T) net.IP {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if p, ok := a.(*net.IPNet); ok && p.IP.To4() != nil && p.IP.IsGlobalUnicast() && !p.IP.IsLoopback() {
			return p.IP
		}
	}
	t.Skip("local non-loopback IPv4 unavailable")
	return nil
}

func TestCarrierPaddingProfileKey(t *testing.T) {
	base := "[Interface]\nPrivateKey = %s\nListenPort = 51820\nAddress = 10.9.0.1/24\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.9.0.2/32\n"
	k, _ := GenerateKeyPair()
	p, _ := GenerateKeyPair()
	parse := func(extra string) (Config, error) {
		return ParseConfig(fmt.Sprintf(base, k.PrivateKey, extra, p.PublicKey))
	}
	if cfg, err := parse("CarrierPadding = off"); err != nil || cfg.Interface.Carrier.PaddedFrames() {
		t.Fatal("padding off with direct carrier must parse as unpadded", err)
	}
	for _, bad := range []string{"CarrierPadding = on", "CarrierPadding = maybe"} {
		if _, err := parse(bad); err == nil {
			t.Fatalf("%q accepted without a TLS carrier", bad)
		}
	}
	cfg := tlsCandidateConfig()
	cfg.Interface.Carrier.Padding = "on"
	if _, err := validateTLSCandidate(cfg); err != nil || validateCarrierMode(cfg, true) != nil {
		t.Fatal("TLS client with padding rejected", err)
	}
	cfg.Interface.Carrier.Padding = "invalid"
	if validateCarrierMode(cfg, true) == nil {
		t.Fatal("invalid padding value accepted")
	}
}
