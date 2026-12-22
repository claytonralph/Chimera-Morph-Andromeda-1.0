// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package awgadapter

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestStaleCredentialDirectoriesAreRemoved(t *testing.T) {
	base := t.TempDir()
	dead := filepath.Join(base, "chimera-autopilot-999999999-x")
	alive := filepath.Join(base, "chimera-autopilot-"+strconv.Itoa(os.Getpid())+"-y")
	other := filepath.Join(base, "unrelated-1-z")
	for _, d := range []string{dead, alive, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	removeStalePrivateDirs(base, "chimera-autopilot-")
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Fatal("dead process directory kept")
	}
	for _, d := range []string{alive, other} {
		if _, err := os.Stat(d); err != nil {
			t.Fatalf("%s removed", d)
		}
	}
}
