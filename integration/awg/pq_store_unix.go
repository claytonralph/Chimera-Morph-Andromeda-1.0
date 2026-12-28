// SPDX-License-Identifier: Apache-2.0

//go:build !windows

// Original Chimera integration glue. No upstream implementation copied.
package awgadapter

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"chimera.dev/pq"
)

// pqStoreDir holds renewed keys: root-only, beside the DNS backup.
var pqStoreDir = defaultPQStoreDir(runtime.GOOS)

func defaultPQStoreDir(goos string) string {
	if goos == "darwin" {
		return "/var/db/chimera/pq" // macOS has no /var/lib
	}
	return "/var/lib/chimera/pq"
}

func pqStorePath() string { return filepath.Join(pqStoreDir, "keys.json") }

func readPQStore(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > pq.MaxStoreSize {
		return nil, errors.New("post-quantum key store is not a private file")
	}
	return os.ReadFile(path)
}

func writePQStore(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keys-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(raw)
	serr := tmp.Sync()
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr, os.Chmod(tmp.Name(), 0o600), os.Rename(tmp.Name(), path)); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}
