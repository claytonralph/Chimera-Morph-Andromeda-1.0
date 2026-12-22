// SPDX-License-Identifier: Apache-2.0

package profilefields

import (
	"strings"
	"testing"
)

func TestTokenBucketDefaultsFollowTheHourlyBudget(t *testing.T) {
	text := disguisedProfile(t, "")
	cfg, err := ParseFields(text, false)
	if err != nil {
		t.Fatal(err)
	}
	i := cfg.Interface
	if i.ChimeraTokenCapacity != DefaultHourlyBudget/60 || i.ChimeraTokenRate != (DefaultHourlyBudget+3599)/3600 {
		t.Fatalf("default bucket %d/%d", i.ChimeraTokenCapacity, i.ChimeraTokenRate)
	}
	cfg, err = ParseFields(strings.Replace(text, "[Peer]", "ChimeraHourlyBudget = 3600000\n\n[Peer]", 1), false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.ChimeraTokenCapacity != 60000 || cfg.Interface.ChimeraTokenRate != 1000 {
		t.Fatalf("bucket for a 3.6 MB budget %d/%d", cfg.Interface.ChimeraTokenCapacity, cfg.Interface.ChimeraTokenRate)
	}
	cfg, err = ParseFields(strings.Replace(text, "[Peer]", "ChimeraHourlyBudget = 128\n\n[Peer]", 1), false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interface.ChimeraTokenCapacity != 2 || cfg.Interface.ChimeraTokenRate != 1 {
		t.Fatalf("small default bucket %d/%d", cfg.Interface.ChimeraTokenCapacity, cfg.Interface.ChimeraTokenRate)
	}
}

func TestTokenBucketSettings(t *testing.T) {
	text := disguisedProfile(t, "")
	with := func(lines string) (Config, error) {
		return ParseFields(strings.Replace(text, "[Peer]", lines+"\n[Peer]", 1), false)
	}
	cfg, err := with("ChimeraTokenCapacity = 4096\nChimeraTokenRate = 512\n")
	if err != nil || cfg.Interface.ChimeraTokenCapacity != 4096 || cfg.Interface.ChimeraTokenRate != 512 {
		t.Fatalf("explicit bucket: %+v %v", cfg.Interface.InterfaceConfig, err)
	}
	cfg, err = with("ChimeraTokenCapacity = 0\n")
	if err != nil || cfg.Interface.ChimeraTokenCapacity != 0 {
		t.Fatalf("bucket off: %v", err)
	}
	for _, bad := range []string{"ChimeraTokenCapacity = 1073741825\n", "ChimeraTokenRate = 1048577\n", "ChimeraTokenCapacity = x\n", "ChimeraTokenRate = 0\n"} {
		if _, err := with(bad); err == nil {
			t.Errorf("%q accepted", strings.TrimSpace(bad))
		}
	}
}
