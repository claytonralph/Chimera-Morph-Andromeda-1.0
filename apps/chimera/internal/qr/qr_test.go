// SPDX-License-Identifier: Apache-2.0

package qr

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The pictures behind these hashes were read back by two independent QR code
// readers (OpenCV here, ZXing in tools/ci/e2e_android.py).
func TestKnownPictures(t *testing.T) {
	for n, want := range map[int]string{1: "afe2035c720a63c5", 100: "85bcc80045f989ae", 420: "a9f36596aff207b5", 800: "db1b69d1d576035a"} {
		c, err := Encode(bytes.Repeat([]byte("Chimera/1"), n)[:n])
		if err != nil {
			t.Fatal(n, err)
		}
		sum := sha256.Sum256([]byte(c.SVGPath()))
		if got := hex.EncodeToString(sum[:8]); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}

func TestTooLong(t *testing.T) {
	if _, err := Encode(make([]byte, 5000)); err == nil {
		t.Fatal("no error")
	}
}

func TestLooksDiffer(t *testing.T) {
	seen := map[string]bool{}
	for look := range Looks {
		c, err := EncodeLook([]byte("the same data"), look)
		if err != nil {
			t.Fatal(err)
		}
		seen[c.SVGPath()] = true
	}
	if len(seen) != Looks {
		t.Fatal(len(seen))
	}
}
