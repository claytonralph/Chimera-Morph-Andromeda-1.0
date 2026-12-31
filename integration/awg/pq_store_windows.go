// SPDX-License-Identifier: Apache-2.0

//go:build windows

// Original Chimera integration glue. No upstream implementation copied.
package awgadapter

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"chimera.dev/pq"
	"golang.org/x/sys/windows"
)

var pqStoreEntropy = []byte("Chimera post-quantum keys v1")

// The store sits beside Autopilot's memory, encrypted for the current user.
func pqStorePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "Chimera", "pq-keys.bin")
}

func pqBlob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func pqCrypt(in []byte, protect bool) ([]byte, error) {
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(pqBlob(in), nil, pqBlob(pqStoreEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(pqBlob(in), nil, pqBlob(pqStoreEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	res := make([]byte, out.Size)
	copy(res, unsafe.Slice(out.Data, out.Size))
	clear(unsafe.Slice(out.Data, out.Size))
	return res, nil
}

func readPQStore(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4*pq.MaxStoreSize {
		return nil, errors.New("post-quantum key store unreadable")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return pqCrypt(raw, false)
}

func writePQStore(path string, raw []byte) error {
	sealed, err := pqCrypt(raw, true)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pq-keys-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(sealed)
	cerr := tmp.Close()
	merr := os.Rename(tmp.Name(), path)
	// Windows refuses while another program, such as a virus scanner, reads it.
	for try := 0; try < 40 && (errors.Is(merr, windows.ERROR_ACCESS_DENIED) || errors.Is(merr, windows.ERROR_SHARING_VIOLATION)); try++ {
		time.Sleep(25 * time.Millisecond)
		merr = os.Rename(tmp.Name(), path)
	}
	if err := errors.Join(werr, cerr, merr); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}
