// SPDX-License-Identifier: Apache-2.0

package contracts_test

import (
	"encoding/json"
	"reflect"
	"testing"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func TestApplicationCleanupEvidence(t *testing.T) {
	for _, s := range []c.Status{
		{Active: true}, {Connected: true}, {Carrier: c.CarrierStatus{Running: true}}, {RuntimeEvidenceAvailable: true}, {ConnectionState: "cleanup_failed"},
	} {
		if !s.CleanupUnconfirmed() {
			t.Fatalf("positive ownership evidence lost: %+v", s)
		}
	}
	if (c.Status{ConnectionState: "disconnected"}).CleanupUnconfirmed() {
		t.Fatal("clean readback contradicted")
	}
}

func TestApplicationStatusJSONRoundTrip(t *testing.T) {
	s := c.Status{Active: true, ConnectionState: "authenticated", RuntimeEvidenceAvailable: true, FullTunnel: true, KillSwitch: true, VPNDNSConfigured: true, ContinuousPQ: "active", Carrier: c.CarrierStatus{Mode: "http3", Running: true, HTTP3Receive: &c.HTTP3ReceiveStats{Enqueued: 22, Forwarded: 20, Overflow: 2, QueueDepth: 1}}, Runtime: c.RuntimeEvidence{GenomeDecisions: 9}}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err = json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"active", "connection_state", "runtime_evidence_available", "full_tunnel", "kill_switch", "vpn_dns_configured", "continuous_pq", "carrier", "runtime"} {
		if _, ok := wire[key]; !ok {
			t.Fatalf("missing %s", key)
		}
	}
	var carrier map[string]json.RawMessage
	if err = json.Unmarshal(wire["carrier"], &carrier); err != nil {
		t.Fatal(err)
	}
	if _, ok := carrier["http3_receive"]; !ok {
		t.Fatal("HTTP/3 evidence lost")
	}
	var got c.Status
	if err = json.Unmarshal(data, &got); err != nil || !reflect.DeepEqual(s, got) {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
}
