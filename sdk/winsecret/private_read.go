// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package winsecret

import (
	"errors"
	"io"
	"math"
	"runtime"
)

// ReadPrivateFile reads a bounded snapshot of a regular private file. The
// opened handle is checked before reading: Windows retains the existing ACL
// verifier, while Unix retains owner-only mode bits. This is input validation,
// not an activation grant or an assertion about the trust of a parent path.
func ReadPrivateFile(path string, limit int64) ([]byte, error) {
	if limit <= 0 || limit == math.MaxInt64 {
		return nil, errors.New("invalid private file size limit")
	}
	f, err := openPrivateInput(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("private file must be regular")
	}
	if runtime.GOOS == "windows" {
		if err := VerifyOpenedFile(f); err != nil {
			return nil, err
		}
	} else if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("private file permissions must be 0600 or stricter")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("private file exceeds size limit")
	}
	return data, nil
}
