// SPDX-License-Identifier: Apache-2.0

//go:build !windows && !darwin

package main

import (
	"fmt"
	"os/exec"
	"runtime"
)

// opensPage: an app of root has no business in the user's desktop on Linux; the
// address is printed instead.
const opensPage = false

// prepareHost has nothing to do here.
func prepareHost() {}

func isElevated() bool        { return true }
func relaunchElevated() error { return nil }

func openBrowser(target string) error {
	if runtime.GOOS == "linux" {
		return exec.Command("xdg-open", target).Start()
	}
	return fmt.Errorf("automatic browser launch unsupported on %s", runtime.GOOS)
}
