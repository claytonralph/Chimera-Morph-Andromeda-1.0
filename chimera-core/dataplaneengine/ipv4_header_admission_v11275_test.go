// SPDX-License-Identifier: Apache-2.0

package dataplaneengine

import (
	"encoding/binary"
	"testing"
)

func TestV11275AuthenticatedIPv4HeaderLengthFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ihl   byte
		total int
		size  int
		valid bool
	}{
		{"zero ihl", 0, 20, 20, false},
		{"four words", 4, 20, 20, false},
		{"header longer than total", 6, 20, 24, false},
		{"header longer than buffer", 6, 24, 20, false},
		{"normal header", 5, 20, 20, true},
		{"options header", 6, 24, 24, true},
		{"extra trailing padding", 5, 20, 36, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := make([]byte, tc.size)
			b[0] = 0x40 | tc.ihl
			binary.BigEndian.PutUint16(b[2:4], uint16(tc.total))
			v := InspectAuthenticatedIP(b)
			if v.Valid != tc.valid {
				t.Fatalf("ihl=%d total=%d bytes=%d admitted=%v", tc.ihl, tc.total, tc.size, v.Valid)
			}
			if tc.valid && len(v.Payload) != tc.total {
				t.Fatalf("payload %d want %d", len(v.Payload), tc.total)
			}
		})
	}
}
