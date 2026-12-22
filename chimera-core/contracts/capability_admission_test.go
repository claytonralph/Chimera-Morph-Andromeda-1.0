// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package contracts

import (
	"context"
	"errors"
	"testing"
)

// The embedded lifecycle is deliberately unused: negotiation is purely local
// and must never invoke Start, Stop, Close or Health to inspect a declaration.
type capabilityFixture struct {
	Backend
	advertised Capability
}

func (b capabilityFixture) Capabilities() Capabilities {
	return Capabilities{Supported: b.advertised}
}

type eventCapabilityFixture struct{ capabilityFixture }

func (eventCapabilityFixture) Events(context.Context, Generation, uint64) ([]Event, error) {
	return nil, nil
}

func TestCapabilityAdmissionRejectsInconsistentAdvertisement(t *testing.T) {
	for _, tc := range []struct {
		name string
		bit  Capability
	}{
		{"peer manager absent", CapabilityPeers},
		{"key manager absent", CapabilityKeys},
		{"packet interface absent", CapabilityOpaquePackets},
		{"unknown advertised bit", 1 << 63},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := eventCapabilityFixture{capabilityFixture{advertised: CapabilityEvents | tc.bit}}
			for _, required := range []Capability{0, CapabilityEvents} {
				if err := CheckCapabilities(b, required); !errors.Is(err, ErrUnsupported) {
					t.Errorf("inconsistent declaration accepted for requirement %d: %v", required, err)
				}
			}
		})
	}
	t.Run("event interface absent", func(t *testing.T) {
		if err := CheckCapabilities(capabilityFixture{advertised: CapabilityEvents}, 0); !errors.Is(err, ErrUnsupported) {
			t.Fatal("inconsistent event declaration accepted", err)
		}
	})
}

func TestCapabilityAdmissionPreservesSupportedSubset(t *testing.T) {
	if err := CheckCapabilities(nil, 0); !errors.Is(err, ErrUnsupported) {
		t.Fatal("missing backend accepted", err)
	}
	b := eventCapabilityFixture{capabilityFixture{advertised: CapabilityEvents}}
	for _, required := range []Capability{0, CapabilityEvents} {
		if err := CheckCapabilities(b, required); err != nil {
			t.Fatal("valid declaration refused", err)
		}
	}
	if err := CheckCapabilities(b, CapabilityKeys); !errors.Is(err, ErrUnsupported) {
		t.Fatal("unadvertised requirement accepted", err)
	}
	if err := CheckCapabilities(capabilityFixture{}, 0); err != nil {
		t.Fatal("valid mandatory-only backend refused", err)
	}
}
