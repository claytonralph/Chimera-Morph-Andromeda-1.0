// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
	"time"
)

func TestV11223CoreOwnsPaddingDecision(t *testing.T) {
	var peer PeerRuntime
	var settings DeviceConfig
	settings.Enabled.Store(true)
	settings.MaxPadding.Store(96)
	req := PaddingRequest{PacketSize: 200, InnerSize: 180, TunnelMTU: 1420, MinMessageSize: 16, MaxMessageSize: 65535}
	draws := 0
	draw := func() uint32 { draws++; return 123456789 }

	padding, profile := peer.SelectPadding(&settings, req, draw)
	if draws != 2 { // one sample for epoch/profile, one for padding
		t.Fatalf("changed non-genome sample order: got %d draws", draws)
	}
	if profile > ProfileWide || padding < 0 || padding > 96 {
		t.Fatalf("unexpected morph decision: extra=%d profile=%d", padding, profile)
	}

	// V11.273: a bad tunnel size is rejected before any randomness or
	// controller transition. It must not drop the underlying data packet.
	draws = 0
	req.TunnelMTU = 0
	padding, _ = peer.SelectPadding(&settings, req, draw)
	if padding != 0 || draws != 0 {
		t.Fatalf("invalid tunnel MTU: extra=%d random calls=%d", padding, draws)
	}
}

func TestV11223CorePaddingNeverExceedsOuterPath(t *testing.T) {
	var peer PeerRuntime
	var config DeviceConfig
	config.Enabled.Store(true)
	config.MaxPadding.Store(1024)
	config.OuterPathMTU.Store(1500)
	var calls int
	rand := func() uint32 { calls++; return uint32(calls * 1103515245) }
	for _, size := range []int{1, 128, 900, 1400, 1460, 1490, 1550, 16384} {
		req := PaddingRequest{PacketSize: size, InnerSize: size, TunnelMTU: 1420, MinMessageSize: 16, MaxMessageSize: 65535}
		extra, _ := peer.SelectPadding(&config, req, rand)
		limit := WirePayloadLimit(req.TunnelMTU, int(config.OuterPathMTU.Load()), req.MinMessageSize, req.MaxMessageSize)
		if extra < 0 || extra > 1024 || (extra > 0 && size+extra > limit) {
			t.Fatalf("wire limit exceeded: packet=%d extra=%d limit=%d", size, extra, limit)
		}
	}
}

func TestV11223CoreEffectiveProfilePrerequisites(t *testing.T) {
	var runtime PeerRuntime
	var cfg DeviceConfig
	cfg.V64ShapingProfile.Store(uint32(ShapingDiversity))
	cfg.V70LivingPolicy.Store(true)
	if got := runtime.EffectiveShapingProfile(&cfg); got != ShapingDiversity {
		t.Fatalf("opt-in must not bypass prerequisites: %d", got)
	}
	cfg.Enabled.Store(true)
	cfg.V61Scheduler.Store(true)
	cfg.Adaptive.Store(true)
	if got := runtime.EffectiveShapingProfile(&cfg); got != ShapingDiversity {
		t.Fatalf("new feedback must preserve default profile: %d", got)
	}
	runtime.Feedback.Observe(time.Now(), SignalHandshakeRetry)
	if got := runtime.EffectiveShapingProfile(&cfg); got != ShapingPerformance {
		t.Fatalf("retry feedback must cap profile: %d", got)
	}
	cfg.V70LivingPolicy.Store(false)
	if got := runtime.EffectiveShapingProfile(&cfg); got != ShapingDiversity {
		t.Fatalf("disabled V70 must preserve configured profile: %d", got)
	}
}
