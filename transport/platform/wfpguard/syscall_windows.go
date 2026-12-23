// SPDX-License-Identifier: Apache-2.0

package wfpguard

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Bindings to fwpuclnt.dll. WFP management functions return their error code
// directly (a DWORD), not through GetLastError, so a non-zero return is the
// error itself. The struct layouts are WireGuard for Windows' (MIT) and are
// checked by types_windows_test.go on Windows.

var (
	modfwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procFwpmEngineOpen0           = modfwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0          = modfwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmProviderAdd0          = modfwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmSubLayerAdd0          = modfwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerGetByKey0     = modfwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmFilterAdd0            = modfwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteByKey0    = modfwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmSubLayerDeleteByKey0  = modfwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmProviderDeleteByKey0  = modfwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmFilterGetById0        = modfwpuclnt.NewProc("FwpmFilterGetById0")
	procFwpmGetAppIdFromFileName0 = modfwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0           = modfwpuclnt.NewProc("FwpmFreeMemory0")
	procFwpmTransactionBegin0     = modfwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0    = modfwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0     = modfwpuclnt.NewProc("FwpmTransactionAbort0")
)

// Not-found results of the delete and get calls (FWP_E_* in winerror.h).
const (
	errFilterNotFound   = syscall.Errno(0x80320003)
	errProviderNotFound = syscall.Errno(0x80320005)
	errSublayerNotFound = syscall.Errno(0x80320007)
)

// wfpErr converts a DWORD result. Only its low 32 bits are defined: on ARM64 a
// code such as 0x80320003 arrives sign-extended in the 64-bit register, and
// would otherwise not equal the same constant.
func wfpErr(r1 uintptr) error {
	code := uint32(r1)
	if code == 0 {
		return nil
	}
	return syscall.Errno(code)
}

func fwpmEngineOpen0(serverName *uint16, authnService wtRpcCAuthN, authIdentity *uintptr, session *wtFwpmSession0, engineHandle unsafe.Pointer) error {
	r1, _, _ := syscall.SyscallN(procFwpmEngineOpen0.Addr(), uintptr(unsafe.Pointer(serverName)), uintptr(authnService), uintptr(unsafe.Pointer(authIdentity)), uintptr(unsafe.Pointer(session)), uintptr(engineHandle))
	return wfpErr(r1)
}

func fwpmEngineClose0(engineHandle uintptr) error {
	r1, _, _ := syscall.SyscallN(procFwpmEngineClose0.Addr(), engineHandle)
	return wfpErr(r1)
}

func fwpmProviderAdd0(engineHandle uintptr, provider *wtFwpmProvider0, sd uintptr) error {
	r1, _, _ := syscall.SyscallN(procFwpmProviderAdd0.Addr(), engineHandle, uintptr(unsafe.Pointer(provider)), sd)
	return wfpErr(r1)
}

func fwpmSubLayerAdd0(engineHandle uintptr, subLayer *wtFwpmSublayer0, sd uintptr) error {
	r1, _, _ := syscall.SyscallN(procFwpmSubLayerAdd0.Addr(), engineHandle, uintptr(unsafe.Pointer(subLayer)), sd)
	return wfpErr(r1)
}

// fwpmSubLayerGetByKey0 returns memory that must be freed with fwpmFreeMemory0.
func fwpmSubLayerGetByKey0(engineHandle uintptr, key *windows.GUID, subLayer *unsafe.Pointer) error {
	r1, _, _ := syscall.SyscallN(procFwpmSubLayerGetByKey0.Addr(), engineHandle, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(subLayer)))
	return wfpErr(r1)
}

func fwpmFilterAdd0(engineHandle uintptr, filter *wtFwpmFilter0, sd uintptr, id *uint64) error {
	r1, _, _ := syscall.SyscallN(procFwpmFilterAdd0.Addr(), engineHandle, uintptr(unsafe.Pointer(filter)), sd, uintptr(unsafe.Pointer(id)))
	return wfpErr(r1)
}

func fwpmFilterDeleteByKey0(engineHandle uintptr, key *windows.GUID) error {
	r1, _, _ := syscall.SyscallN(procFwpmFilterDeleteByKey0.Addr(), engineHandle, uintptr(unsafe.Pointer(key)))
	return wfpErr(r1)
}

func fwpmSubLayerDeleteByKey0(engineHandle uintptr, key *windows.GUID) error {
	r1, _, _ := syscall.SyscallN(procFwpmSubLayerDeleteByKey0.Addr(), engineHandle, uintptr(unsafe.Pointer(key)))
	return wfpErr(r1)
}

func fwpmProviderDeleteByKey0(engineHandle uintptr, key *windows.GUID) error {
	r1, _, _ := syscall.SyscallN(procFwpmProviderDeleteByKey0.Addr(), engineHandle, uintptr(unsafe.Pointer(key)))
	return wfpErr(r1)
}

// fwpmFilterGetById0 returns memory that must be freed with fwpmFreeMemory0.
func fwpmFilterGetById0(engineHandle uintptr, id uint64, filter *unsafe.Pointer) error {
	r1, _, _ := syscall.SyscallN(procFwpmFilterGetById0.Addr(), engineHandle, uintptr(id), uintptr(unsafe.Pointer(filter)))
	return wfpErr(r1)
}

func fwpmGetAppIdFromFileName0(fileName *uint16, appID unsafe.Pointer) error {
	r1, _, _ := syscall.SyscallN(procFwpmGetAppIdFromFileName0.Addr(), uintptr(unsafe.Pointer(fileName)), uintptr(appID))
	return wfpErr(r1)
}

// fwpmFreeMemory0 takes the ADDRESS of the pointer to free (void**).
func fwpmFreeMemory0(p unsafe.Pointer) {
	syscall.SyscallN(procFwpmFreeMemory0.Addr(), uintptr(p))
}

func fwpmTransactionBegin0(engineHandle uintptr, flags uint32) error {
	r1, _, _ := syscall.SyscallN(procFwpmTransactionBegin0.Addr(), engineHandle, uintptr(flags))
	return wfpErr(r1)
}

func fwpmTransactionCommit0(engineHandle uintptr) error {
	r1, _, _ := syscall.SyscallN(procFwpmTransactionCommit0.Addr(), engineHandle)
	return wfpErr(r1)
}

func fwpmTransactionAbort0(engineHandle uintptr) error {
	r1, _, _ := syscall.SyscallN(procFwpmTransactionAbort0.Addr(), engineHandle)
	return wfpErr(r1)
}
