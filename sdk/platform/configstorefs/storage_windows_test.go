// SPDX-License-Identifier: Apache-2.0

package configstorefs

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func privateTestDir(t *testing.T) (string, string) {
	t.Helper()
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		t.Fatal(e)
	}
	owner := u.User.Sid.String()
	// The test owns this temporary parent. Windows may return a different
	// canonical spelling (for example a long name) from the temp-path API.
	// Provision the fixture under the native final path; never normalise an
	// untrusted production storage request inside Open.
	parent := t.TempDir()
	h, e := openHandle(parent, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, nil)
	if e != nil {
		t.Fatal(e)
	}
	buf := make([]uint16, 32768)
	n, e := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	closeErr := windows.CloseHandle(h)
	if e != nil || closeErr != nil || n == 0 || n >= uint32(len(buf)) {
		t.Fatal("test parent canonical path unavailable", e, closeErr)
	}
	final := windows.UTF16ToString(buf[:n])
	canonical, ok := strings.CutPrefix(final, `\\?\`)
	if !ok || !filepath.IsAbs(canonical) || filepath.Clean(canonical) != canonical || len(filepath.VolumeName(canonical)) != 2 {
		t.Fatal("test parent is not a canonical local drive path")
	}
	dir := filepath.Join(canonical, "private")
	sd, e := privateDescriptor(owner)
	if e != nil {
		t.Fatal(e)
	}
	p, e := windows.UTF16PtrFromString(dir)
	if e != nil {
		t.Fatal(e)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	e = windows.CreateDirectory(p, &sa)
	runtime.KeepAlive(sd)
	if e != nil {
		t.Fatal(e)
	}
	return dir, owner
}

func TestWindowsStoreRejectsUnsafeACL(t *testing.T) {
	_, owner := privateTestDir(t)
	for _, s := range []string{"O:" + owner + "D:P(A;;FA;;;WD)", "O:" + owner + "D:(A;;FA;;;" + owner + ")", "O:" + owner + "D:NO_ACCESS_CONTROL"} {
		sd, e := windows.SecurityDescriptorFromString(s)
		if e != nil {
			t.Fatal(e)
		}
		if !errors.Is(checkACL(sd, owner), ErrUnsafe) {
			t.Fatal("unsafe ACL accepted")
		}
	}
}

func TestWindowsFilesystemCloseFailureRemainsObservable(t *testing.T) {
	// Deliberately invalid fixture: no real handle can be closed twice.
	f := &FS{dir: windows.InvalidHandle, lock: windows.InvalidHandle}
	first := f.Close()
	if first == nil {
		t.Fatal("expected closure error")
	}
	if again := f.Close(); again != first {
		t.Fatalf("closure outcome changed: first %v, repeated %v", first, again)
	}
}
