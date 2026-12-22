// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	c "chimera.dev/contracts"
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestNativeExecutionProfileAdmission(t *testing.T) {
	a, b := contractKeys(t)
	profile := func(flags string) string {
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.1/24\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.2/32\n", a.PrivateKey, flags, b.PublicKey)
	}
	for _, tc := range []struct {
		name, flags string
		want        c.Capability
	}{
		{"default everything on", "", c.CapabilityNativeMorph | c.CapabilityNativeGenome},
		{"explicit off", "ChimeraAllRuntime = false", 0},
		{"morph", "ChimeraMorph = true", c.CapabilityNativeMorph},
		{"both", "ChimeraMorph = true\nChimeraGenome = true", c.CapabilityNativeMorph | c.CapabilityNativeGenome},
		{"invalid", "ChimeraGenome = true", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(nil)
			backend := NewContractBackend(m, profile(tc.flags), "lab")
			if got := backend.Capabilities().Supported; got != c.CapabilityEvents|tc.want {
				t.Fatalf("capabilities %v", got)
			}
			called := false
			backend.connect = func() error { called = true; return errors.New("test must not allocate resources") }
			for _, bit := range []c.Capability{c.CapabilityNativeMorph, c.CapabilityNativeGenome, c.CapabilityOpaquePackets} {
				if tc.want&bit == 0 {
					if err := backend.Start(context.Background(), 1, bit); !errors.Is(err, c.ErrUnsupported) || called {
						t.Fatalf("unsupported feature admitted: %v", err)
					}
				}
			}
		})
	}
}

func TestApplicationNativeExecutionReadback(t *testing.T) {
	a, b := contractKeys(t)
	profile := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.1/24\nListenPort = %d\nChimeraMorph = true\nChimeraGenome = true\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.2/32\n", a.PrivateKey, labUDPPort(t), b.PublicKey)
	for _, mismatch := range []bool{false, true} {
		t.Run(fmt.Sprintf("mismatch=%v", mismatch), func(t *testing.T) {
			m := NewManager(nil)
			app := NewApplicationManager(m)
			app.connect = func(raw, _ string) error {
				cfg, e := ParseConfig(raw)
				if e != nil {
					return e
				}
				if mismatch {
					cfg.Interface.ChimeraGenome = false
				}
				_, core, dev := labDevice(t, cfg)
				m.dev, m.core, m.iface = dev, core, "memory"
				m.cleanup = func() error { return nil }
				return nil
			}
			e := app.Connect(profile, "memory")
			if mismatch {
				if e == nil || app.Status().Active {
					t.Fatal("mismatched execution accepted")
				}
				if app.owner.Snapshot().Active || app.Observe(t.Context(), func(ctx context.Context, g c.Generation, v c.ObservationSource) error {
					events, e := v.Events(ctx, g, 0)
					if e != nil {
						return e
					}
					if len(events) != 1 || events[0].Kind != c.EventFailed {
						return fmt.Errorf("invalid failure event")
					}
					return nil
				}) != nil {
					t.Fatal("invalid failure lifecycle")
				}
			} else {
				if e != nil || !app.Status().Active {
					t.Fatal(e)
				}
				if app.Observe(t.Context(), func(ctx context.Context, g c.Generation, v c.ObservationSource) error {
					if !v.Capabilities().Has(c.CapabilityNativeMorph | c.CapabilityNativeGenome) {
						return fmt.Errorf("missing native capability")
					}
					return nil
				}) != nil {
					t.Fatal("native capabilities not negotiated")
				}
			}
			if e = app.Disconnect(); e != nil {
				t.Fatal(e)
			}
		})
	}
}
