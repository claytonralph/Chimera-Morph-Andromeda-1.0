// SPDX-License-Identifier: Apache-2.0

package configstorefs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// FS owns a private, pre-provisioned NTFS directory. The trusted installer
// must protect its ancestors. Processes with the same trusted identity and
// administrators are outside the threat model, as on Linux. No network shares.
type FS struct {
	mu        sync.Mutex
	profileMu sync.Mutex
	path      string
	owner     string
	dir, lock windows.Handle
	closed    bool
	closeErr  error
	before    func(string) error // package-private fault injection
}

func privateDescriptor(owner string) (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.SecurityDescriptorFromString("O:" + owner + "D:P(A;;FA;;;" + owner + ")(A;;FA;;;SY)(A;;FA;;;BA)")
}

func checkACL(sd *windows.SECURITY_DESCRIPTOR, owner string) error {
	if sd == nil {
		return ErrUnsafe
	}
	trusted := func(s *windows.SID) bool {
		return s != nil && s.IsValid() && (s.String() == owner || s.IsWellKnown(windows.WinLocalSystemSid) || s.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}
	o, _, e := sd.Owner()
	if e != nil || !trusted(o) {
		return ErrUnsafe
	}
	ctl, _, e := sd.Control()
	if e != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		return ErrUnsafe
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount == 0 || acl.AceCount > 256 {
		return ErrUnsafe
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &a) != nil || a == nil || a.Header.AceSize < 16 || a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return ErrUnsafe
		}
		sid := (*windows.SID)(unsafe.Pointer(&a.SidStart))
		n := *(*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(sid)) + 1))
		if n > 15 || int(a.Header.AceSize) < 16+4*int(n) || !trusted(sid) {
			return ErrUnsafe
		}
	}
	return nil
}

func checkObject(h windows.Handle, path, owner string, dir bool) error {
	var i windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &i) != nil || i.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (i.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir || (!dir && i.NumberOfLinks != 1) {
		return ErrUnsafe
	}
	buf := make([]uint16, 32768)
	n, e := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if e != nil || n == 0 || n >= uint32(len(buf)) || !strings.EqualFold(strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), path) {
		return ErrUnsafe
	}
	sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return ErrUnsafe
	}
	return checkACL(sd, owner)
}

func openHandle(path string, access, share, mode, flags uint32, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return windows.InvalidHandle, ErrUnsafe
	}
	var sa *windows.SecurityAttributes
	if sd != nil {
		sa = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	}
	h, e := windows.CreateFile(p, access, share, sa, mode, flags|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	runtime.KeepAlive(sd)
	if errors.Is(e, windows.ERROR_FILE_NOT_FOUND) || errors.Is(e, windows.ERROR_PATH_NOT_FOUND) {
		return h, os.ErrNotExist
	}
	return h, e
}

func openPrivateDirectory(path string) (*FS, error) {
	// Reject aliases, ADS, relative paths and UNC. Only fixed NTFS volumes.
	vol := filepath.VolumeName(path)
	if len(vol) != 2 || vol[1] != ':' || !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) <= 3 || strings.ContainsAny(path[2:], ":\x00") {
		return nil, ErrUnsafe
	}
	root, e := windows.UTF16PtrFromString(vol + `\`)
	if e != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return nil, ErrUnsafe
	}
	fsname := make([]uint16, 32)
	var flags uint32
	if windows.GetVolumeInformation(root, nil, 0, nil, nil, &flags, &fsname[0], uint32(len(fsname))) != nil || flags&windows.FILE_PERSISTENT_ACLS == 0 || windows.UTF16ToString(fsname) != "NTFS" {
		return nil, ErrUnsafe
	}
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, e
	}
	owner := u.User.Sid.String()
	d, e := openHandle(path, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, nil)
	if e != nil {
		return nil, e
	}
	f := &FS{path: path, owner: owner, dir: d, lock: windows.InvalidHandle}
	fail := func(e error) (*FS, error) { return nil, errors.Join(e, f.Close()) }
	if e = checkObject(d, path, owner, true); e != nil {
		return fail(e)
	}
	return f, nil
}

func openPrivateOwner(path, stagePrefix string) (*FS, error) {
	f, e := openPrivateDirectory(path)
	if e != nil {
		return nil, e
	}
	fail := func(e error) (*FS, error) { return nil, errors.Join(e, f.Close()) }
	sd, e := privateDescriptor(f.owner)
	if e != nil {
		return fail(e)
	}
	lp := filepath.Join(path, ".owner.lock")
	h, e := openHandle(lp, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, sd)
	if errors.Is(e, windows.ERROR_SHARING_VIOLATION) {
		return fail(ErrBusy)
	}
	if e != nil {
		return fail(e)
	}
	f.lock = h
	if e = checkObject(h, lp, f.owner, false); e != nil {
		return fail(e)
	}
	if e = f.cleanStages(stagePrefix); e != nil {
		return fail(e)
	}
	return f, nil
}
func (f *FS) check() error {
	if f.closed {
		return os.ErrClosed
	}
	if f.dir == 0 || f.dir == windows.InvalidHandle || f.lock == 0 || f.lock == windows.InvalidHandle {
		return ErrUnsafe
	}
	return checkObject(f.dir, f.path, f.owner, true)
}
func (f *FS) openSlot(slot string) (*os.File, error) {
	p := filepath.Join(f.path, slot)
	h, e := openHandle(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, nil)
	if e != nil {
		return nil, e
	}
	if e = checkObject(h, p, f.owner, false); e != nil {
		return nil, observedRecordError(errors.Join(e, windows.CloseHandle(h)))
	}
	return os.NewFile(uintptr(h), p), nil
}
func (f *FS) cleanStages(prefix string) (result error) {
	// Scan in bounded batches, with no deletion of unrecognised or unsafe entries.
	d, e := os.Open(f.path)
	if e != nil {
		return e
	}
	defer func() { result = errors.Join(result, d.Close()) }()
	for {
		entries, e := d.ReadDir(128)
		for _, entry := range entries {
			name := entry.Name()
			suffix, ok := strings.CutPrefix(name, prefix)
			if !ok || len(suffix) != 32 {
				continue
			}
			if _, e := hex.DecodeString(suffix); e != nil {
				continue
			}
			r, e := f.openSlot(name)
			if e != nil {
				return e
			}
			if e = r.Close(); e != nil {
				return e
			}
			if e = os.Remove(filepath.Join(f.path, name)); e != nil {
				return e
			}
		}
		if errors.Is(e, io.EOF) {
			return nil
		}
		if e != nil {
			return e
		}
	}
}

func (f *FS) step(s string) error {
	if f.before != nil {
		return f.before(s)
	}
	return nil
}

// publish requires mu and an acquired directory/lock. The ordinary store
// retains replacement semantics; enrolment uses the same transaction without
// MOVEFILE_REPLACE_EXISTING, including when a destination appears mid-flight.
func (f *FS) publish(slot string, data []byte, replace bool) (published bool, result error) {
	if e := f.check(); e != nil {
		return false, e
	}
	if len(data) == 0 || len(data) > 2<<20 {
		return false, ErrUnsafe
	}
	r, e := f.openSlot(slot)
	if e == nil {
		if e = r.Close(); e != nil {
			return false, e
		}
		if !replace {
			return false, os.ErrExist
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return false, e
	}
	var random [16]byte
	if _, e = rand.Read(random[:]); e != nil {
		return false, e
	}
	prefix := ".stage-"
	if !replace && !validSlot(slot) {
		prefix = ".enrol-stage-"
	}
	stage := filepath.Join(f.path, prefix+hex.EncodeToString(random[:]))
	sd, e := privateDescriptor(f.owner)
	if e != nil {
		return false, e
	}
	h, e := openHandle(stage, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, sd)
	if e != nil {
		return false, e
	}
	out := os.NewFile(uintptr(h), stage)
	closeStage := closeOnce(out.Close)
	moved := false
	defer func() {
		result = errors.Join(result, closeStage())
		if !moved {
			result = errors.Join(result, discardStage(func() error { return os.Remove(stage) }))
		}
	}()
	if e = checkObject(h, stage, f.owner, false); e != nil {
		return false, e
	}
	if _, e = out.Write(data); e != nil {
		return false, e
	}
	if e = f.step("file-sync"); e != nil {
		return false, e
	}
	if e = out.Sync(); e != nil {
		return false, e
	}
	if !replace {
		if _, e = out.Seek(0, io.SeekStart); e != nil {
			return false, e
		}
		if e = verifyPublication(out, data); e != nil {
			return false, e
		}
	}
	if e = closeStage(); e != nil {
		return false, e
	}
	if e = f.step("rename"); e != nil {
		return false, e
	}
	from, _ := windows.UTF16PtrFromString(stage)
	to, _ := windows.UTF16PtrFromString(filepath.Join(f.path, slot))
	// No copy-across-volume fallback. Treat a failed native publish as uncertain.
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	} else if e = f.check(); e != nil {
		return false, e
	}
	if e = windows.MoveFileEx(from, to, flags); e != nil {
		return true, e
	}
	moved = true
	if e = f.step("publication-sync"); e != nil {
		return true, e
	}
	target := filepath.Join(f.path, slot)
	h, e = openHandle(target, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, nil)
	if e != nil {
		return true, e
	}
	// Keep exclusive ownership of the exact opened record through flush and
	// readback. Once MoveFileEx has returned, failures are uncertain.
	publishedFile := os.NewFile(uintptr(h), target)
	if publishedFile == nil {
		return true, errors.Join(ErrUnsafe, windows.CloseHandle(h))
	}
	defer func() { result = errors.Join(result, publishedFile.Close()) }()
	if e = checkObject(h, target, f.owner, false); e != nil {
		return true, e
	}
	if e = windows.FlushFileBuffers(h); e != nil {
		return true, e
	}
	if e = f.step("readback"); e != nil {
		return true, e
	}
	if e = verifyPublication(publishedFile, data); e != nil {
		return true, e
	}
	if !replace {
		if e = f.check(); e != nil {
			return true, e
		}
	}
	return true, nil
}
func (f *FS) Close() error {
	// Profile operations take profileMu before mu; preserve that order.
	f.profileMu.Lock()
	defer f.profileMu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return f.closeErr
	}
	f.closed = true
	var e error
	if f.lock != 0 && f.lock != windows.InvalidHandle {
		e = windows.CloseHandle(f.lock)
	}
	var dirErr error
	if f.dir == 0 || f.dir == windows.InvalidHandle {
		dirErr = ErrUnsafe
	} else {
		dirErr = windows.CloseHandle(f.dir)
	}
	f.closeErr = errors.Join(e, dirErr)
	return f.closeErr
}

func validSlot(slot string) bool { return slot == "active.cfg" || slot == "previous.cfg" }
