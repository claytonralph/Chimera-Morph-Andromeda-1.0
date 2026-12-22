// SPDX-License-Identifier: Apache-2.0

package uapiwire

import (
	"strings"
	"testing"
)

func TestValidateEndpointCommitOrdering(t *testing.T) {
	cases := []struct {
		name    string
		lines   []string
		wantErr bool
	}{
		{
			name:    "later same-peer mobility directive is rejected",
			lines:   []string{"public_key=AbCd", "endpoint=127.0.0.1:5000", "public_key=abcd", "chimera_endpoint_select=1"},
			wantErr: true,
		},
		{
			name:    "ordinary scalar after endpoint remains allowed",
			lines:   []string{"public_key=abcd", "endpoint=127.0.0.1:5000", "public_key=ABCD", "preshared_key=00"},
			wantErr: false,
		},
		{
			name:    "other peer mobility remains allowed",
			lines:   []string{"public_key=aaaa", "endpoint=127.0.0.1:5000", "public_key=bbbb", "chimera_endpoint_select=1"},
			wantErr: false,
		},
		{
			name:    "mobility before endpoint preserves order",
			lines:   []string{"public_key=abcd", "chimera_endpoint_select=1", "public_key=ABCD", "endpoint=127.0.0.1:5000"},
			wantErr: false,
		},
		{
			name:    "repeated endpoint directives preserve order",
			lines:   []string{"public_key=abcd", "endpoint=127.0.0.1:5000", "public_key=ABCD", "endpoint=127.0.0.1:5001"},
			wantErr: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := SetPlan{}
			for i, line := range tc.lines {
				key, value, _ := strings.Cut(line, "=")
				plan.Directives = append(plan.Directives, Directive{LineIndex: i, Key: key, Value: value, PeerSection: key != "public_key"})
			}
			err := ValidateEndpointCommitOrdering(plan)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateEndpointCommitOrdering() error = %v, wantErr %t", err, tc.wantErr)
			}
		})
	}
}
