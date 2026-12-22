// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"testing"

	"chimera.dev/controller/intelligence"
	morph "chimera.dev/morphengine/morph"
)

// Every posture changes only sender-side Morph policy and the normal
// posture restores the profile's own values, timing switch included.
func TestMorphPostureAppliesAndRestoresShapes(t *testing.T) {
	cfg := &morph.DeviceConfig{}
	cfg.V64ShapingProfile.Store(uint32(morph.ShapingBalanced))
	cfg.TimingJitterUS.Store(500)
	cfg.TimingGapUS.Store(1000)
	apply := morphPosture(cfg)
	apply(intelligence.PostureDiversity, nil)
	if cfg.V64ShapingProfile.Load() != uint32(morph.ShapingDiversity) || cfg.TimingJitterUS.Load() != 1000 {
		t.Fatal("diversity posture not applied")
	}
	apply(intelligence.PostureEvolve, &intelligence.Shape{Profile: uint32(morph.ShapingDiversity), JitterUS: 1600, GapUS: 3000})
	if cfg.TimingJitterUS.Load() != 1600 || cfg.TimingGapUS.Load() != 3000 || !cfg.TimingEnabled.Load() {
		t.Fatal("evolving shape not applied")
	}
	apply(intelligence.PostureEvolve, &intelligence.Shape{Profile: 3, JitterUS: 99999, GapUS: 99999})
	if cfg.TimingJitterUS.Load() > morph.MaxTimingJitterUS || cfg.TimingGapUS.Load() > morph.MaxTimingGapUS {
		t.Fatal("shape timing not capped")
	}
	apply("normal", nil)
	if cfg.V64ShapingProfile.Load() != uint32(morph.ShapingBalanced) || cfg.TimingJitterUS.Load() != 500 || cfg.TimingGapUS.Load() != 1000 || cfg.TimingEnabled.Load() {
		t.Fatal("normal posture did not restore the profile's own shaping")
	}
}

func TestPeerTransferByKey(t *testing.T) {
	raw := "private_key=00\npublic_key=aa\nrx_bytes=5\ntx_bytes=6\npublic_key=BB\nlast_handshake_time_sec=1\nrx_bytes=123456789\ntx_bytes=42\n"
	if rx, tx := peerTransferByKey(raw, "bb"); rx != 123456789 || tx != 42 {
		t.Fatalf("got %d %d", rx, tx)
	}
	if rx, tx := peerTransferByKey(raw, "cc"); rx != 0 || tx != 0 {
		t.Fatal("absent peer has traffic")
	}
}
