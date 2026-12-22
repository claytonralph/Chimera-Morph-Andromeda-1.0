// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package configstorefs

import (
	"errors"
	"path/filepath"
)

var ErrEnrolmentUncertain = errors.New("enrolment publication uncertain; inspect before retrying")

func enrolmentPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && validEnrolmentName(filepath.Base(path))
}

// ReadEnrolmentFile is read-only. Reuse the private NTFS parent and opened
// file checks without acquiring the mutable store lock or removing stages.
// As with the existing store, the caller must trust the directory ancestors.
func ReadEnrolmentFile(path string, limit int) (data []byte, result error) {
	if !enrolmentPath(path) || limit < 1 || limit > 2<<20 {
		return nil, ErrUnsafe
	}
	f, err := openPrivateDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		result = errors.Join(result, f.Close())
		if result != nil {
			clear(data)
			data = nil
		}
	}()
	r, err := f.openSlot(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	return readOwnedRecord(r, limit, func() error {
		s, err := r.Stat()
		if err != nil {
			return err
		}
		if s.Size() > int64(limit) {
			return ErrLimit
		}
		return nil
	})
}

// CreateEnrolmentFile uses the existing private, locked, staged publication
// transaction, with a native no-replace move. Use a dedicated enrolment
// directory, not the configuration or DPAPI vault directory.
func CreateEnrolmentFile(path string, data []byte) (result error) {
	if !enrolmentPath(path) || len(data) == 0 || len(data) > 2<<20 {
		return ErrUnsafe
	}
	f, err := openPrivateOwner(filepath.Dir(path), ".enrol-stage-")
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if err := f.Close(); err != nil {
			result = errors.Join(result, err)
			if published {
				result = errors.Join(result, ErrEnrolmentUncertain)
			}
		}
	}()
	f.mu.Lock()
	published, err = f.publish(filepath.Base(path), data, false)
	f.mu.Unlock()
	if err != nil && published {
		return errors.Join(ErrEnrolmentUncertain, err)
	}
	if err != nil {
		return err
	}
	if !published {
		return ErrUnsafe
	}
	return nil
}
