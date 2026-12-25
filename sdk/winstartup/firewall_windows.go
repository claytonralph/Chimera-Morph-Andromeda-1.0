// SPDX-License-Identifier: Apache-2.0

package winstartup

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// VerifyLocalLockdownInterface additionally binds the checkpoint to the
// actual Wintun interface selected for this daemon instance.
func VerifyLocalLockdownInterface(alias string) error {
	if alias == "" {
		return fmt.Errorf("missing tunnel alias")
	}
	return verifyLocalLockdown(alias)
}

func verifyLocalLockdown(alias string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// The script must be installed alongside the daemon in a protected
	// directory. Never accept a path from an environment variable.
	script := filepath.Join(filepath.Dir(exe), "Set-ChimeraLockdown.ps1")
	if st, err := os.Stat(script); err != nil || st.IsDir() {
		return fmt.Errorf("Windows lockdown verifier is not installed alongside daemon")
	}
	// Ask Windows directly for the trusted system directory, without relying
	// on PATH or user-controlled SystemRoot values.
	sysdir, err := windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(sysdir) {
		return fmt.Errorf("cannot determine Windows system directory: %v", err)
	}
	powershell := filepath.Join(sysdir, "WindowsPowerShell", "v1.0", "powershell.exe")
	if st, err := os.Stat(powershell); err != nil || st.IsDir() {
		return fmt.Errorf("built-in PowerShell not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	args := []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Action", "Verify"}
	if alias != "" {
		args = append(args, "-TunnelAlias", alias)
	}
	cmd := exec.CommandContext(ctx, powershell, args...)
	out, err := cmd.CombinedOutput()
	if err != nil || !exactVerificationMarker(string(out), "CHIMERA_FIREWALL_POLICY_PRESENT_V1") {
		return fmt.Errorf("Windows lockdown verification failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
