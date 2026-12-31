// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"time"
)

// moveIntoPlace puts a finished file in the place of an earlier one. Windows
// refuses that for a moment while another program, such as a virus scanner,
// reads one of the two.
func moveIntoPlace(from, to string) error {
	for try := 1; ; try++ {
		err := os.Rename(from, to)
		if err == nil || try >= 40 || !fileInUse(err) {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func fileInUse(err error) bool {
	const accessDenied, sharingViolation, lockViolation = 5, 32, 33
	var e syscall.Errno
	return runtime.GOOS == "windows" && errors.As(err, &e) && (e == accessDenied || e == sharingViolation || e == lockViolation)
}
