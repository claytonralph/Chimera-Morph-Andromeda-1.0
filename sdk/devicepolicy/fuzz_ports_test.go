// SPDX-License-Identifier: Apache-2.0

package devicepolicy

import "testing"

func FuzzParseAuxiliaryPorts(f *testing.F) {
	f.Add("51821,51822")
	f.Add("0,65536")
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		ports, err := ParseAuxiliaryPorts(in)
		if err != nil {
			return
		}
		seen := map[uint16]bool{}
		for _, p := range ports {
			if p == 0 || seen[p] {
				t.Fatalf("accepted invalid or duplicate port %d in %q", p, in)
			}
			seen[p] = true
		}
	})
}
