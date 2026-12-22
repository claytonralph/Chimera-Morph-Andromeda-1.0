// SPDX-License-Identifier: Apache-2.0

package uapiwire

import (
	"chimera.dev/configengine/transactionpolicy"
	"fmt"
	"strings"
)

// endpointMobilityDirective identifies peer settings whose semantics depend
// on the live endpoint or mobility state. If an explicit endpoint= has been
// staged for a peer, a later such directive in another section for the same
// peer would otherwise run before the deferred endpoint commit and invert the
// request's original order.
func endpointMobilityDirective(key string) bool {
	switch key {
	case "chimera_endpoint_pool",
		"chimera_endpoint_failover",
		"chimera_endpoint_select",
		"chimera_hop_interval_seconds",
		"chimera_ip_random_interval_seconds",
		"chimera_auto_hop_interval_seconds",
		"chimera_ip_failover_verified",
		"chimera_ip_probe_index",
		"chimera_hop_allow",
		"chimera_hop_request_index",
		"chimera_hop_cancel",
		"chimera_endpoint_probe_index",
		"chimera_endpoint_probe_cancel":
		return true
	default:
		return false
	}
}

// ValidateEndpointCommitOrdering rejects a cross-section ordering that cannot
// be preserved while endpoint publication is deferred to commit. The existing
// same-section endpoint/mobility compatibility check remains in device
// preflight. Ordinary peer scalars and operations for other peers are
// unaffected. Public-key text is compared case-insensitively as UAPI hex.
func ValidateEndpointCommitOrdering(plan SetPlan) error {
	currentPeer := ""
	operations := make([]transactionpolicy.EndpointOrderOperation, 0, len(plan.Directives))
	keys := make(map[int]string)
	for _, directive := range plan.Directives {
		if directive.Key == "public_key" {
			currentPeer = strings.ToLower(directive.Value)
			continue
		}
		if currentPeer == "" {
			continue
		}
		var kind transactionpolicy.EndpointOrderKind
		switch {
		case directive.Key == "endpoint":
			kind = transactionpolicy.EndpointPublication
		case endpointMobilityDirective(directive.Key):
			kind = transactionpolicy.EndpointDependentMutation
		default:
			continue
		}
		operations = append(operations, transactionpolicy.EndpointOrderOperation{Peer: currentPeer, Index: directive.LineIndex, Kind: kind})
		keys[directive.LineIndex] = directive.Key
	}
	if err := transactionpolicy.ValidateEndpointOrdering(operations); err != nil {
		if conflict, ok := err.(transactionpolicy.EndpointOrderConflict); ok {
			return fmt.Errorf("endpoint at line %d must not precede later mobility directive %q for the same peer", conflict.PublicationIndex, keys[conflict.MutationIndex])
		}
		return err
	}
	return nil
}
