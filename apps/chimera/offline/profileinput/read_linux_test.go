// SPDX-License-Identifier: Apache-2.0

//go:build linux

package profileinput

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateProfileRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.conf")
	body := bytes.Repeat([]byte("x"), MaxProfileBytes)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Read(path)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatal("bounded private snapshot unavailable", err)
	}
	clear(got)
	if err := os.WriteFile(path, append(body, 'x'), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(path); err == nil || got != nil {
		t.Fatal("oversized profile accepted")
	}
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(path); err == nil || got != nil {
		t.Fatal("nonprivate file accepted")
	}
}
