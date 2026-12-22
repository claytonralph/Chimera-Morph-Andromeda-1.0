// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"fmt"
	"os/exec"
	"runtime"
)

func isElevated() bool        { return true }
func relaunchElevated() error { return nil }

func openBrowser(target string) error {
	if runtime.GOOS == "linux" {
		return exec.Command("xdg-open", target).Start()
	}
	return fmt.Errorf("automatic browser launch unsupported on %s", runtime.GOOS)
}
