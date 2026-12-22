// SPDX-License-Identifier: Apache-2.0

package quicbridge

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestV1197PrivateKeyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePrivateKeyFile(path); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePrivateKeyFile(path); err == nil {
		t.Fatal("accepted readable TLS key")
	}
}
