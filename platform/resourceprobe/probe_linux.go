// SPDX-License-Identifier: Apache-2.0

package resourceprobe

import (
	"io"
	"os"
)

// OpenHandles counts entries in /proc/self/fd, excluding the directory used for
// the measurement. This is an approximate process-wide FD count, not a socket
// count or a stable snapshot under concurrent open/close operations.
// No descriptor targets, paths or identities are read or retained.
func OpenHandles() (uint64, error) {
	f, err := os.Open("/proc/self/fd")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var count uint64
	for {
		names, e := f.Readdirnames(128)
		count += uint64(len(names))
		if e == io.EOF {
			break
		}
		if e != nil {
			return 0, e
		}
	}
	if count == 0 {
		return 0, ErrIncomplete
	}
	return count - 1, nil
}
