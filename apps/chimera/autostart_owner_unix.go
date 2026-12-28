// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// rootOwnedPath refuses a program that someone other than root could replace:
// a service would then run it with root rights at every start.
func rootOwnedPath(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return errors.New("other users can change " + p + "; move Chimera to a folder of root first, for example: sudo install -D -t /opt/chimera chimera")
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

func leaveConsole() {}

func writeAdminFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}
