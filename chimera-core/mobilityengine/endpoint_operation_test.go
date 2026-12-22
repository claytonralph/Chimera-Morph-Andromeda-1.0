// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import "testing"

func TestTypedEndpointTransaction(t *testing.T) {
	resolve := func(string) (PeerView, error) {
		return PeerView{ID: "peer", Exists: true, Candidates: []string{"127.0.0.1:1001", "127.0.0.1:1002"}}, nil
	}
	ops := []EndpointOperation{{Kind: SelectPeer, Value: "a"}, {Kind: SetCandidatePool, Value: "127.0.0.1:1001"}, {Kind: SelectPeer, Value: "alias"}, {Kind: SelectCandidate, Value: "0"}}
	if err := ValidateEndpointOperations(resolve, ops); err != nil {
		t.Fatal(err)
	}
	ops[3].Value = "1"
	if err := ValidateEndpointOperations(resolve, ops); err == nil {
		t.Fatal("accepted stale staged pool")
	}
	if err := ValidateEndpointOperations(nil, ops); err == nil {
		t.Fatal("missing resolver accepted")
	}
	if err := ValidateEndpointOperations(resolve, []EndpointOperation{{Kind: 255}}); err == nil {
		t.Fatal("unknown operation accepted")
	}
	if err := ValidateEndpointOperations(func(string) (PeerView, error) { return PeerView{}, nil }, ops); err == nil {
		t.Fatal("missing canonical identity accepted")
	}
}
