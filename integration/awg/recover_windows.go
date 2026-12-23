// SPDX-License-Identifier: Apache-2.0

// Original Chimera integration glue. No upstream implementation copied.
package awgadapter

import (
	"context"
	"fmt"
	"time"

	"chimera.dev/platform/wfpguard"
)

// BlockLeftBehind reports whether an earlier session's kill switch is still
// blocking the internet. Ask only while this process has no session.
func BlockLeftBehind() (bool, error) { return wfpguard.Present() }

// RecoverHost removes the kill switch left by an interrupted session:
// Chimera's own WFP filters, then the Windows Firewall lockdown when the
// installer's script is present. It refuses while a running Chimera owns the
// filters.
func RecoverHost(logf func(string, string, ...any)) error {
	removed, err := wfpguard.Clear()
	if err != nil {
		return fmt.Errorf("remove the kill switch: %w", err)
	}
	if removed {
		logf("INFO", "Removed the kill switch left by an earlier session")
	}
	script, err := windowsLockdownScript()
	if err != nil {
		return nil // no Windows Firewall lockdown on this computer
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
