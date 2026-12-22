// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"net/netip"
	"testing"
)

func TestTLSCarrierBindAllowsOnlyConfiguredRelayPool(t *testing.T) {
	cfg := CarrierConfig{Mode: "tls", Role: "client", Listen: "127.0.0.1:51002", RelayPorts: []string{"127.0.0.1:51002", "127.0.0.1:51003"}}
	b := newCarrierBind(&carrierTestBind{}, cfg).(*carrierBind)
	for _, raw := range []string{"127.0.0.1:51002", "127.0.0.1:51003"} {
		a := netip.MustParseAddrPort(raw)
		if !b.allows(carrierTestEndpoint{a}) {
			t.Fatalf("configured relay port rejected: %s", raw)
		}
	}
	for _, raw := range []string{"127.0.0.1:51004", "127.0.0.2:51002", "192.0.2.1:51002"} {
		a := netip.MustParseAddrPort(raw)
		if b.allows(carrierTestEndpoint{a}) {
			t.Fatalf("unconfigured endpoint admitted: %s", raw)
		}
	}
}
