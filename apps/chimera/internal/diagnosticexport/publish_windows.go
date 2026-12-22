// SPDX-License-Identifier: Apache-2.0

//go:build windows

package diagnosticexport

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const publishedReadFlags = os.O_RDWR

func validSlot(slot string) bool {
	// No alternate data streams, path separators, or ambiguous Win32 aliases.
	return !strings.ContainsAny(slot, ":/\\") && strings.TrimRight(slot, ". ") == slot
}

// Windows cannot fsync a directory opened for reading. Use the native
// same-volume no-replace, write-through move instead, and subsequently flush
// and read back the exact published file. All directory-local access remains
// relative to the original os.Root except the native move, for which we pin
// and identity-check its canonical directory. The caller must supply a trusted
// local parent (including its ancestors), as required by Write.
func publish(root *os.Root, dir *os.File, stage, slot string) error {
	var original windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(dir.Fd()), &original); err != nil {
		return errors.New("diagnostic directory identity unavailable")
	}
	if original.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || original.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("diagnostic directory identity unavailable")
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(dir.Fd()), &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || n >= uint32(len(buf)) {
		return errors.New("diagnostic directory path unavailable")
	}
	path := windows.UTF16ToString(buf[:n])
	// Canonical DOS path on a local volume only, not a UNC share.
	if !strings.HasPrefix(path, `\\?\`) || len(path) < 7 || path[5] != ':' || path[6] != '\\' {
		return errors.New("diagnostic directory is not a local volume")
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errors.New("diagnostic directory path unavailable")
	}
	// Withhold FILE_SHARE_DELETE so the canonical directory cannot be
	// replaced or removed during MoveFileEx. Do not follow a reparse point.
	pinned, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return errors.New("diagnostic directory pin unavailable")
	}
	defer windows.CloseHandle(pinned)
	var current windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(pinned, &current); err != nil ||
		current.VolumeSerialNumber != original.VolumeSerialNumber ||
		current.FileIndexHigh != original.FileIndexHigh || current.FileIndexLow != original.FileIndexLow ||
		current.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("diagnostic directory identity changed")
	}
	from, err := windows.UTF16PtrFromString(filepath.Join(path, stage))
	if err != nil {
		return errors.New("diagnostic staging path unavailable")
	}
	to, err := windows.UTF16PtrFromString(filepath.Join(path, slot))
	if err != nil {
		return errors.New("diagnostic destination path unavailable")
	}
	// No REPLACE_EXISTING or COPY_ALLOWED. A concurrent destination wins;
	// publication must not overwrite it or expose a partially written file.
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return errors.New("diagnostic publication refused or durability uncertain")
	}
	if _, err := root.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		return errors.New("diagnostic published; staging cleanup uncertain")
	}
	return nil
}

func syncPublished(f *os.File) error { return f.Sync() }
