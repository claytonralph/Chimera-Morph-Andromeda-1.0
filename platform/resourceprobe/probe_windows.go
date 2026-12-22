// SPDX-License-Identifier: Apache-2.0

package resourceprobe

import (
	"syscall"
	"unsafe"
)

var getProcessHandleCount = syscall.NewLazyDLL("kernel32.dll").NewProc("GetProcessHandleCount")

// OpenHandles returns the current process's kernel handle count, not a socket
// count. GetCurrentProcess's pseudo-handle requires no cleanup or extra rights.
func OpenHandles() (uint64, error) {
	if err := getProcessHandleCount.Find(); err != nil {
		return 0, ErrUnsupported
	}
	var count uint32
	ok, _, _ := getProcessHandleCount.Call(^uintptr(0), uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		return 0, ErrIncomplete
	}
	return uint64(count), nil
}
