// SPDX-License-Identifier: Apache-2.0

//go:build linux

package servercli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"chimera.dev/chimeraapp/offline/directsetup"
)

func TestNilOutputPreventsServerPublication(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "server.conf")
	peer, err := directsetup.CreateLocalIdentity(filepath.Join(dir, "peer.key"))
	if err != nil {
		t.Fatal(err)
	}
	var output *bytes.Buffer
	if Enrol([]string{"--config", path, "--peer", peer + "@10.203.71.2"}, output) == nil {
		t.Fatal("typed nil output accepted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("unexpected server publication")
	}
}
