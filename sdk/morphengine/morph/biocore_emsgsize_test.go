// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"testing"
)

func TestV813AmbiguousEMSGSIZENeverProvesOptionalPadding(t *testing.T) {
	for _, tc := range []struct {
		name    string
		padding []int
		want    bool
	}{
		{"empty", nil, false},
		{"all_padded", []int{16, 32}, true},
		{"one_unpadded", []int{16, 0}, false},
		{"all_unpadded", []int{0, 0}, false},
		{"invalid_accounting", []int{1100}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var e PathBatchEvidence
			for _, pad := range tc.padding {
				e.Observe(1000, pad)
			}
			if got := OversizePaddingAttributable(e); got != tc.want {
				t.Fatalf("attribution: %t", got)
			}
		})
	}
}
