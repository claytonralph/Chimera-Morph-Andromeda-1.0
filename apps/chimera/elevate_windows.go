// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const opensPage = true

func prepareHost() {}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func elevatedParameters(argv []string) string {
	// Put the internal elevation marker first so the standard flag parser sees it.
	// Drop any caller-supplied copy, then preserve every other original argument.
	args := []string{"--elevated"}
	for _, arg := range argv {
		if arg == "--elevated" || strings.HasPrefix(arg, "--elevated=") {
			continue
		}
		args = append(args, arg)
	}
	for i := range args {
		args[i] = syscall.EscapeArg(args[i])
	}
	return strings.Join(args, " ")
}

func relaunchElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString(elevatedParameters(os.Args[1:]))
	if err != nil {
		return err
	}
	shell := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteW")
	result, _, callErr := shell.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(args)), 0, 1)
	if result <= 32 {
		if callErr != syscall.Errno(0) {
			return callErr
		}
		return syscall.EINVAL
	}
	return nil
}

// Resolve the OS-owned Explorer executable explicitly, never through an
// elevated process's working directory or PATH.
func openBrowser(target string) error {
	dir, err := windows.GetWindowsDirectory()
	if err != nil {
		return err
	}
	return exec.Command(filepath.Join(dir, "explorer.exe"), target).Start()
}
