// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"chimera.dev/platform"
	"chimera.dev/platform/wfpguard"
)

// The Windows Firewall lockdown script knows no such handover.
func canKeepBlocked() bool { return !windowsLockdownInstalled() && wfpguard.Available() }

func networkPresent() bool {
	gateway, _ := currentNetworkIdentity()
	return gateway != ""
}

func warmNativeShell() {
	if shell, err := platform.NativeWindowsShell(); err == nil {
		shell.Warm()
	}
}
