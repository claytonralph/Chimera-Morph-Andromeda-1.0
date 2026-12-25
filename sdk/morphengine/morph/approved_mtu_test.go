// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "testing"

func TestApprovedOuterMTUBounds(t *testing.T) {
	cases := []struct{ base, approved, want int }{
		{1452, 0, 1452}, {1452, 1500, 1452}, {1500, 1500, 1452},
		{1412, 1500, 1412}, {1452, 1300, 1252}, {1452, 576, 528},
		{1452, 575, 0}, {1452, 9001, 0}, {0, 1500, 0}, {-12, 1500, 0},
	}
	for _, tc := range cases {
		got := ApplyApprovedOuterMTU(tc.base, tc.approved)
		if got != tc.want {
			t.Errorf("base=%d approved=%d got %d want %d", tc.base, tc.approved, got, tc.want)
		}
	}
}

func TestApprovedOuterMTUNeverRaises(t *testing.T) {
	for base := 0; base <= 9000; base += 7 {
		for approved := 576; approved <= 9000; approved += 97 {
			v := ApplyApprovedOuterMTU(base, approved)
			if v < 0 || v > base || v > approved-OuterIPv6UDPOverhead {
				t.Fatalf("base=%d approved=%d result=%d", base, approved, v)
			}
		}
	}
}
