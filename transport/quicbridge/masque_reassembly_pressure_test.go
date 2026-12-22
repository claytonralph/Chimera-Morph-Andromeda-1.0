// SPDX-License-Identifier: Apache-2.0

// Copyright (c) 2026 Chimera contributors
package quicbridge

import (
	"bytes"
	"testing"
	"time"
)

// A burst of lost tail fragments must not prevent new complete packets from
// being delivered for the entire orphan expiry interval.
func TestH3ReassemblySurvivesOrphanSaturation(t *testing.T) {
	for _, adaptive := range []bool{false, true} {
		name := "v2"
		if adaptive {
			name = "v3"
		}
		t.Run(name, func(t *testing.T) {
			var legacy masqueAssembler
			var modern masqueAdaptiveAssembler
			now := time.Now()
			accept := func(p []byte) ([]byte, bool, error) {
				if adaptive {
					return modern.accept(p, now)
				}
				return legacy.accept(p, now)
			}
			frames := func(payload []byte) [][]byte {
				f := &v11148MTUSender{max: MaxWirePacket + 1}
				if err := sendMASQUEDataMode(f, payload, true, adaptive); err != nil {
					t.Fatal(err)
				}
				if len(f.frames) != 2 {
					t.Fatalf("want two fragments, got %d", len(f.frames))
				}
				out := make([][]byte, 2)
				for i, b := range f.frames {
					var ok bool
					out[i], ok = parseContextDatagram(b)
					if !ok {
						t.Fatal("invalid context")
					}
				}
				return out
			}
			for i := 0; i < masquePendingMax; i++ {
				p := frames(bytes.Repeat([]byte{byte(i)}, 1350))
				if _, complete, err := accept(p[0]); err != nil || complete {
					t.Fatalf("orphan %d: complete=%v err=%v", i, complete, err)
				}
			}
			for i := 0; i < masquePendingMax*2; i++ {
				want := bytes.Repeat([]byte{byte(i + 1)}, 1350)
				p := frames(want)
				if _, complete, err := accept(p[0]); err != nil || complete {
					t.Fatalf("new first fragment %d rejected: complete=%v err=%v", i, complete, err)
				}
				got, complete, err := accept(p[1])
				if err != nil || !complete || !bytes.Equal(got, want) {
					t.Fatalf("new packet %d not delivered: complete=%v err=%v", i, complete, err)
				}
				if len(legacy.pending) > masquePendingMax || len(modern.pending) > masquePendingMax {
					t.Fatal("pending bound exceeded")
				}
			}
		})
	}
}
