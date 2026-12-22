// SPDX-License-Identifier: Apache-2.0

package tlsbridge

import (
	"testing"
)

func TestPaddingRoundsToBuckets(t *testing.T) {
	for _, c := range []struct{ n, want int }{{1, 255}, {255, 1}, {256, 0}, {257, 255}, {1420, 116}, {MaxPaddedPayload, 0}, {MaxPaddedPayload - 1, 1}} {
		if got := paddingFor(c.n, PaddedBucket); got != c.want {
			t.Fatalf("paddingFor(%d)=%d want %d", c.n, got, c.want)
		}
	}
	if _, err := paddedBatchSize([][]byte{make([]byte, MaxPaddedPayload)}, PaddedBucket); err != nil {
		t.Fatal("single maximum packet must fit", err)
	}
	if _, err := paddedBatchSize([][]byte{make([]byte, MaxPaddedPayload+1)}, PaddedBucket); err == nil {
		t.Fatal("oversized packet accepted")
	}
	five := make([][]byte, 5)
	for i := range five {
		five[i] = make([]byte, MaxPaddedPayload)
	}
	if _, err := paddedBatchSize(five, PaddedBucket); err == nil {
		t.Fatal("batch above one TLS record accepted")
	}
}
