// SPDX-License-Identifier: Apache-2.0

package transactionpolicy

import (
	"errors"
	"testing"
)

func TestNeutralEndpointOrder(t *testing.T) {
	first := EndpointOrderOperation{"peer", 1, EndpointPublication}
	later := EndpointOrderOperation{"peer", 3, EndpointDependentMutation}
	other := EndpointOrderOperation{"other", 2, EndpointDependentMutation}
	for _, ops := range [][]EndpointOrderOperation{nil, {later, first}, {first, other}, {first, first}} {
		if e := ValidateEndpointOrdering(ops); e != nil {
			t.Fatal(e)
		}
	}
	var conflict EndpointOrderConflict
	if e := ValidateEndpointOrdering([]EndpointOrderOperation{first, other, later}); !errors.As(e, &conflict) || conflict.PublicationIndex != 1 || conflict.MutationIndex != 3 {
		t.Fatalf("expected exact conflict: %v", e)
	}
	for _, op := range []EndpointOrderOperation{{"", 0, EndpointPublication}, {"peer", -1, EndpointPublication}, {"peer", 0, 0}} {
		if ValidateEndpointOrdering([]EndpointOrderOperation{op}) == nil {
			t.Fatal("invalid operation admitted")
		}
	}
}
