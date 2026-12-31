// SPDX-License-Identifier: Apache-2.0

package main

import "errors"

// Android starts the app itself when it is chosen as the always-on VPN.
func autostartOn() bool { return false }

func setAutostart(bool) error {
	return errors.New("Android has its own setting for this: Always-on VPN")
}
