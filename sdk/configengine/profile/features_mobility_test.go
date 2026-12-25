// SPDX-License-Identifier: Apache-2.0

package profile

import "testing"

func TestMobilityModeDependencies(t *testing.T) {
	ok := []InterfaceConfig{
		{},
		{MobilityMode: "off"},
		{ChimeraMobility: true, MobilityMode: "porthop", MobilityIntervalSeconds: 60},
		{ChimeraMobility: true, MobilityMode: "iphop", MobilityIntervalSeconds: 3600},
		{ChimeraMobility: true, MobilityMode: "failover"},
		{ChimeraMobility: true, MobilityMode: "verifiedip"},
	}
	for _, i := range ok {
		if err := i.ValidateFeatureDependencies(); err != nil {
			t.Fatalf("%+v: %v", i, err)
		}
	}
	bad := []InterfaceConfig{
		{MobilityIntervalSeconds: 60},
		{MobilityMode: "porthop", MobilityIntervalSeconds: 60},
		{ChimeraMobility: true, MobilityMode: "porthop"},
		{ChimeraMobility: true, MobilityMode: "porthop", MobilityIntervalSeconds: 10},
		{ChimeraMobility: true, MobilityMode: "failover", MobilityIntervalSeconds: 60},
		{ChimeraMobility: true, MobilityMode: "teleport"},
		{ChimeraMobility: true, MobilityMode: "failover", Carrier: CarrierConfig{Mode: "quic"}},
	}
	for _, i := range bad {
		if err := i.ValidateFeatureDependencies(); err == nil {
			t.Fatalf("accepted %+v", i)
		}
	}
}
