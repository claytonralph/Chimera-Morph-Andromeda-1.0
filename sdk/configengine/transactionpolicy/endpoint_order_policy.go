// SPDX-License-Identifier: Apache-2.0

// Neutral ordering policy extracted from the historical endpoint_order.go.
package transactionpolicy

import "fmt"

// EndpointOrderKind describes the relative effect of a staged operation.
type EndpointOrderKind uint8

const (
	EndpointPublication EndpointOrderKind = iota + 1
	EndpointDependentMutation
)

// EndpointOrderOperation uses an opaque, already canonical peer identity.
// No backend field names or encoded configuration values cross this boundary.
type EndpointOrderOperation struct {
	Peer  string
	Index int
	Kind  EndpointOrderKind
}
type EndpointOrderConflict struct{ PublicationIndex, MutationIndex int }

func (e EndpointOrderConflict) Error() string {
	return fmt.Sprintf("endpoint publication at %d precedes dependent mutation at %d", e.PublicationIndex, e.MutationIndex)
}

// ValidateEndpointOrdering rejects an order that would be inverted by deferred
// publication. The caller must supply operations in their original order.
func ValidateEndpointOrdering(ops []EndpointOrderOperation) error {
	seen := make(map[string]int)
	for _, op := range ops {
		if op.Peer == "" || op.Index < 0 {
			return fmt.Errorf("invalid endpoint ordering operation")
		}
		switch op.Kind {
		case EndpointPublication:
			if _, exists := seen[op.Peer]; !exists {
				seen[op.Peer] = op.Index
			}
		case EndpointDependentMutation:
			if first, exists := seen[op.Peer]; exists {
				return EndpointOrderConflict{first, op.Index}
			}
		default:
			return fmt.Errorf("unknown endpoint ordering operation")
		}
	}
	return nil
}
