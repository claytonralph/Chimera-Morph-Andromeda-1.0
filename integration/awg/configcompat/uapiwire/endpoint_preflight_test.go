// SPDX-License-Identifier: Apache-2.0

package uapiwire

import (
	"chimera.dev/mobilityengine"
	"errors"
	"strings"
	"testing"
)

func fixtureResolver(pk string) (mobilityengine.PeerView, error) {
	switch pk {
	case "peer-a":
		return mobilityengine.PeerView{ID: "canonical-a", Exists: true, Candidates: []string{"127.0.0.1:1001", "127.0.0.1:1002"}}, nil
	case "peer-a-alias":
		return mobilityengine.PeerView{ID: "canonical-a", Exists: true, Candidates: []string{"127.0.0.1:1001", "127.0.0.1:1002"}}, nil
	case "peer-b":
		return mobilityengine.PeerView{ID: "canonical-b", Exists: true, Candidates: []string{"127.0.0.1:2001"}}, nil
	case "new-peer":
		return mobilityengine.PeerView{ID: "canonical-new", Exists: false}, nil
	default:
		return mobilityengine.PeerView{}, errors.New("invalid peer identity")
	}
}

func TestMobilityEnginePeerIdentityAndStagedPools(t *testing.T) {
	cases := []struct {
		input string
		ok    bool
	}{
		{"public_key=peer-a\nchimera_endpoint_pool=127.0.0.1:1\npublic_key=peer-a-alias\nchimera_endpoint_select=0\n", true},
		{"public_key=peer-a\nchimera_endpoint_pool=127.0.0.1:1\npublic_key=peer-a-alias\nchimera_endpoint_select=1\n", false},
		{"replace_peers=true\npublic_key=peer-a\nchimera_endpoint_select=0\n", false},
		{"public_key=peer-a\nremove=true\npublic_key=peer-a-alias\nchimera_endpoint_select=0\n", false},
		{"public_key=new-peer\nchimera_endpoint_pool=127.0.0.1:1,127.0.0.1:2\nchimera_endpoint_select=1\n", true},
		{"public_key=new-peer\nchimera_endpoint_select=0\n", false},
		{"public_key=peer-a\nchimera_endpoint_pool=127.0.0.1:1001,127.0.0.1:1002\nchimera_endpoint_failover=true\n", true},
		{"public_key=peer-a\nchimera_endpoint_pool=127.0.0.1:1001\nchimera_endpoint_failover=true\n", false},
	}
	for _, tc := range cases {
		err := ValidateEndpointConfig(fixtureResolver, strings.Split(tc.input, "\n"))
		if (err == nil) != tc.ok {
			t.Errorf("input=%q, want success %v, got %v", tc.input, tc.ok, err)
		}
	}
}

func TestEndpointWireAdmission(t *testing.T) {
	for _, tc := range []struct {
		input string
		valid bool
	}{
		{"public_key=peer-a\nchimera_endpoint_select=1\n", true},
		{"public_key=peer-a\nchimera_endpoint_select=100\n", false},
		{"chimera_endpoint_select=bad\npublic_key=peer-a\n", true},
		{"public_key=peer-a\n\nchimera_endpoint_select=100\n", true},
	} {
		if err := ValidateEndpointConfig(fixtureResolver, strings.Split(tc.input, "\n")); (err == nil) != tc.valid {
			t.Fatal(err)
		}
	}
}
