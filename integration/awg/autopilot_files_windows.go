// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateSecurityAttributes grants full access to the current user,
// LocalSystem and Administrators only, with inheritance from the parent
// blocked: the ACL the carrier credential readers (winsecret) accept.
func privateSecurityAttributes() (*windows.SecurityAttributes, error) {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	owner := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + owner + "D:P(A;OICI;FA;;;" + owner + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// makePrivateTempDir creates a protected directory under the user's
// temporary folder for one session's carrier credentials.
func makePrivateTempDir(prefix string) (string, error) {
	sa, err := privateSecurityAttributes()
	if err != nil {
		return "", err
	}
	for i := 0; i < 8; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		dir := filepath.Join(os.TempDir(), prefix+hex.EncodeToString(b[:]))
		p, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return "", err
		}
		if err := windows.CreateDirectory(p, sa); err == nil {
			return dir, nil
		} else if err != windows.ERROR_ALREADY_EXISTS {
			return "", err
		}
	}
	return "", os.ErrExist
}

func writePrivateFile(path string, data []byte) error {
	sa, err := privateSecurityAttributes()
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
