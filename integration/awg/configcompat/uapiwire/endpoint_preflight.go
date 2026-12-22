// SPDX-License-Identifier: Apache-2.0

// Backend SET translation for existing Chimera endpoint policy.
package uapiwire

import (
	"chimera.dev/mobilityengine"
	"strings"
)

func ValidateEndpointConfig(resolve mobilityengine.Resolver, lines []string) error {
	var ops []mobilityengine.EndpointOperation
	for _, line := range lines {
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		var kind mobilityengine.EndpointOperationKind
		switch key {
		case "public_key":
			kind = mobilityengine.SelectPeer
		case "replace_peers":
			kind = mobilityengine.ReplacePeers
		case "remove":
			kind = mobilityengine.RemovePeer
		case "update_only":
			kind = mobilityengine.UpdateExistingPeer
		case "endpoint":
			kind = mobilityengine.SetEndpoint
		case "chimera_endpoint_pool":
			kind = mobilityengine.SetCandidatePool
		case "chimera_endpoint_select":
			kind = mobilityengine.SelectCandidate
		case "chimera_ip_failover_verified":
			kind = mobilityengine.SetVerifiedFailover
		case "chimera_hop_interval_seconds":
			kind = mobilityengine.SetPortSchedule
		case "chimera_ip_random_interval_seconds":
			kind = mobilityengine.SetIPSchedule
		case "chimera_ip_probe_index":
			kind = mobilityengine.SetProbeIndex
		case "chimera_endpoint_failover":
			kind = mobilityengine.SetAutomaticFailover
		default:
			continue
		}
		ops = append(ops, mobilityengine.EndpointOperation{Kind: kind, Value: value})
	}
	return mobilityengine.ValidateEndpointOperations(resolve, ops)
}
