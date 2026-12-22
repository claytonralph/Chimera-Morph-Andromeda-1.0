// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"chimera.dev/chimeraapp/offline/directsetup"
)

func TestOrdinaryIdentityRefusals(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "identity.key")
	var out bytes.Buffer
	if err := runOrdinaryIdentityCommand([]string{"create", "--key-file", key}, &out); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, bad, filepath.Join(dir, "missing"), "relative"} {
		out.Reset()
		if err := runOrdinaryIdentityCommand([]string{"show", "--key-file", path}, &out); err == nil || out.Len() != 0 {
			t.Fatal("unsafe identity admitted")
		}
	}
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := directsetup.LocalPublicIdentity(key); err == nil {
		t.Fatal("insecure file admitted")
	}
}
