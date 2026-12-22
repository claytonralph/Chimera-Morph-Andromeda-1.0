// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package configstorefs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsEnrolmentCreateOnlyAndRead(t *testing.T) {
	dir, _ := privateTestDir(t)
	path := filepath.Join(dir, "identity.key")
	if _, err := ReadEnrolmentFile(path, 32); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing file not classified", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".owner.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read modified directory", err)
	}
	want := []byte("synthetic-key-fixture")
	if err := CreateEnrolmentFile(path, want); err != nil {
		t.Fatal(err)
	}
	if err := CreateEnrolmentFile(path, []byte("replacement")); !errors.Is(err, os.ErrExist) {
		t.Fatal("replacement not refused", err)
	}
	raw, err := ReadEnrolmentFile(path, 32)
	if err != nil || !bytes.Equal(raw, want) {
		t.Fatal("readback mismatch", err)
	}
	if _, err := ReadEnrolmentFile(path, 1); !errors.Is(err, ErrLimit) {
		t.Fatal("limit not enforced", err)
	}
	alias := filepath.Join(dir, "alias.key")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadEnrolmentFile(path, 32); !errors.Is(err, ErrUnsafe) {
		t.Fatal("hard link accepted", err)
	}
	if err := CreateEnrolmentFile(path, []byte("replacement")); err == nil {
		t.Fatal("unsafe destination accepted")
	}
	for _, name := range []string{"active.cfg", "NUL.key", "identity.key:stream"} {
		if err := CreateEnrolmentFile(filepath.Join(dir, name), want); !errors.Is(err, ErrUnsafe) {
			t.Fatal("invalid name accepted", err)
		}
	}
}

func TestWindowsEnrolmentUnsafeParentRefused(t *testing.T) {
	dir, _ := privateTestDir(t)
	parent := filepath.Dir(dir)
	unsafeDir := filepath.Join(parent, "unsafe")
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	wpath, err := windows.UTF16PtrFromString(unsafeDir)
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	err = windows.CreateDirectory(wpath, &sa)
	runtime.KeepAlive(sd)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(unsafeDir, "key.key")
	if err := CreateEnrolmentFile(path, []byte("synthetic")); !errors.Is(err, ErrUnsafe) {
		t.Fatal("unsafe directory accepted", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unsafe file created", err)
	}
}

func TestWindowsEnrolmentDoesNotCleanMutableStoreStages(t *testing.T) {
	dir, owner := privateTestDir(t)
	stage := filepath.Join(dir, ".stage-00000000000000000000000000000000")
	sd, err := privateDescriptor(owner)
	if err != nil {
		t.Fatal(err)
	}
	h, err := openHandle(stage, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, sd)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	if err := CreateEnrolmentFile(filepath.Join(dir, "client.conf"), []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stage); err != nil {
		t.Fatal("mutable store stage altered", err)
	}
}
