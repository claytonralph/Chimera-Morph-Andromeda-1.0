// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "testing"

// V11.273 Core admission must not rely on adapter-only opt-in and keepalive
// filtering. Rejected decisions have no randomness or policy-state side effect.
func TestV11273PaddingAdmissionFailsClosedBeforeSampler(t *testing.T) {
	valid := PaddingRequest{PacketSize: 200, TunnelMTU: 1420, InnerSize: 140, MinMessageSize: 32, MaxMessageSize: 2048}
	cases := []struct {
		name    string
		enabled bool
		request PaddingRequest
	}{
		{"disabled morph", false, valid},
		{"keepalive", true, PaddingRequest{PacketSize: 200, TunnelMTU: 1420, InnerSize: 0, MinMessageSize: 32, MaxMessageSize: 2048}},
		{"negative inner", true, PaddingRequest{PacketSize: 200, TunnelMTU: 1420, InnerSize: -1, MinMessageSize: 32, MaxMessageSize: 2048}},
		{"inner larger than packet", true, PaddingRequest{PacketSize: 200, TunnelMTU: 1420, InnerSize: 300, MinMessageSize: 32, MaxMessageSize: 2048}},
		{"short frame", true, PaddingRequest{PacketSize: 20, TunnelMTU: 1420, InnerSize: 10, MinMessageSize: 32, MaxMessageSize: 2048}},
		{"oversized frame", true, PaddingRequest{PacketSize: 2049, TunnelMTU: 1420, InnerSize: 140, MinMessageSize: 32, MaxMessageSize: 2048}},
		{"invalid minimum frame", true, PaddingRequest{PacketSize: 200, TunnelMTU: 1420, InnerSize: 140, MinMessageSize: -1, MaxMessageSize: 2048}},
		{"invalid maximum frame", true, PaddingRequest{PacketSize: 200, TunnelMTU: 1420, InnerSize: 140, MinMessageSize: 2049, MaxMessageSize: 2048}},
		{"zero tunnel mtu", true, PaddingRequest{PacketSize: 200, TunnelMTU: 0, InnerSize: 140, MinMessageSize: 32, MaxMessageSize: 2048}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var r PeerRuntime
			var config DeviceConfig
			config.Enabled.Store(tc.enabled)
			config.MaxPadding.Store(96)
			samples := 0
			extra, _ := r.SelectPadding(&config, tc.request, func() uint32 { samples++; return 2 })
			if extra != 0 || samples != 0 {
				t.Fatalf("rejected input produced padding=%d or consumed %d random samples", extra, samples)
			}
			if _, _, ready := r.Controller.Snapshot(); ready {
				t.Fatal("rejected packet initialized the profile controller")
			}
		})
	}
}

func TestV11273PaddingNilDependenciesFailClosed(t *testing.T) {
	var r PeerRuntime
	var c DeviceConfig
	c.Enabled.Store(true)
	c.MaxPadding.Store(96)
	valid := PaddingRequest{PacketSize: 200, TunnelMTU: 1420, InnerSize: 140, MinMessageSize: 32, MaxMessageSize: 2048}
	if n, _ := r.SelectPadding(nil, valid, func() uint32 { return 2 }); n != 0 {
		t.Fatal("nil configuration padded data")
	}
	if n, _ := r.SelectPadding(&c, valid, nil); n != 0 {
		t.Fatal("nil randomness source padded data")
	}
}

func TestV11273ValidDataStillUsesMorphDecision(t *testing.T) {
	var r PeerRuntime
	var c DeviceConfig
	c.Enabled.Store(true)
	c.MaxPadding.Store(96)
	request := PaddingRequest{PacketSize: 200, TunnelMTU: 1420, InnerSize: 140, MinMessageSize: 32, MaxMessageSize: 2048}
	samples := 0
	extra, profile := r.SelectPadding(&c, request, func() uint32 { samples++; return 2 })
	if samples == 0 || extra != 2 || profile != ProfileWide {
		t.Fatalf("valid Morph path changed: extra=%d profile=%d samples=%d", extra, profile, samples)
	}
}
