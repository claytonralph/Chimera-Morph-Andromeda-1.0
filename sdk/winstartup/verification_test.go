// SPDX-License-Identifier: Apache-2.0

package winstartup

import (
	"strings"
	"testing"
)

func TestExactVerificationMarker(t *testing.T) {
	for _, marker := range []string{"CHIMERA_FIREWALL_POLICY_PRESENT_V1", "CHIMERA_TUNNEL_NETWORK_PRESENT_V1"} {
		for _, tc := range []struct {
			name, output string
			want         bool
		}{
			{"complete", marker, true},
			{"crlf", marker + "\r\n", true},
			{"diagnostic", "failed: " + marker, false},
			{"suffix", marker + "_INVALID", false},
			{"duplicate", marker + "\n" + marker, false},
			{"empty", "", false},
			{"oversized", strings.Repeat("x", 65536) + "\n" + marker, false},
		} {
			t.Run(marker+"/"+tc.name, func(t *testing.T) {
				if got := exactVerificationMarker(tc.output, marker); got != tc.want {
					t.Fatalf("got %t want %t", got, tc.want)
				}
			})
		}
	}
}
