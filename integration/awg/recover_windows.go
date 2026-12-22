// SPDX-License-Identifier: Apache-2.0

// Original Chimera integration glue. No upstream implementation copied.
package awgadapter

import (
	"context"
	"fmt"
	"time"
)

// RecoverHost removes the Windows Firewall kill switch left by an
// interrupted session when the installer's lockdown script is present.
// Chimera's own WFP filters belong to its process, so Windows removes them
// when it exits. Run it only while Chimera is not connected.
func RecoverHost(logf func(string, string, ...any)) error {
	script, err := windowsLockdownScript()
	if err != nil {
		logf("INFO", "No lockdown script installed; Windows removed Chimera's own kill-switch filters when it exited")
		return nil
	}
	run, err := windowsPowerShellRunner(context.Background(), 60*time.Second)
	if err != nil {
		return err
	}
	if _, err := run(fmt.Sprintf("& '%s' -Action Remove", script)); err != nil {
		return fmt.Errorf("remove the Windows Firewall kill switch: %w", err)
	}
	logf("INFO", "Removed the Windows Firewall kill switch")
	return nil
}
