//go:build !windows

// SPDX-License-Identifier: Apache-2.0
package tlsbridge

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialSizeLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "large")
	f, e := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(maxCredentialBytes + 1); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if _, e = readCredential(p, true); e == nil {
		t.Fatal("oversized file accepted")
	}
}
