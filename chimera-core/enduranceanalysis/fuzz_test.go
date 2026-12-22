// SPDX-License-Identifier: Apache-2.0

package enduranceanalysis

import "testing"

func FuzzParseSample(f *testing.F) {
	f.Add([]byte(`{"t":1,"rx":2}`))
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, in []byte) {
		_, _ = parse(in)
	})
}
