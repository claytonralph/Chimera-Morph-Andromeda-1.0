// SPDX-License-Identifier: Apache-2.0

package configstorefs

import (
	"bytes"
	"testing"
)

func FuzzReadBoundedRecord(f *testing.F) {
	f.Add([]byte("record"), 16)
	f.Add(bytes.Repeat([]byte{1}, 64), 8)
	f.Fuzz(func(t *testing.T, in []byte, limit int) {
		if limit < 0 || limit > 1<<16 {
			return
		}
		out, err := readBoundedRecord(bytes.NewReader(in), limit)
		if err == nil && (len(out) > limit || !bytes.Equal(out, in[:len(out)])) {
			t.Fatalf("record %d bytes, limit %d", len(out), limit)
		}
	})
}
