// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"testing"
	"time"
)

// FuzzParsePeerHandshakes: device status text is parsed for mobility
// decisions; malformed text must be rejected, never panic or go negative.
func FuzzParsePeerHandshakes(f *testing.F) {
	f.Add("public_key=aa\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\nrx_bytes=10\n")
	f.Add("last_handshake_time_sec=-1\n")
	f.Add("")
	now := time.Unix(1_800_000_000, 0)
	f.Fuzz(func(t *testing.T, in string) {
		hs, err := parsePeerHandshakes(in, now)
		if err != nil {
			return
		}
		for _, h := range hs {
			if h.After(now) {
				t.Fatalf("handshake in the future: %v", h)
			}
		}
	})
}
