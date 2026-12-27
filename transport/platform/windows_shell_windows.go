// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/windows"
)

// NativeWindowsShell is the application's one PowerShell session. It uses the
// built-in PowerShell from the trusted system directory, never PATH.
var NativeWindowsShell = sync.OnceValues(func() (*WindowsShell, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("resolve native PowerShell: %v", err)
	}
	exe := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	prepare := func(cmd *exec.Cmd) *exec.Cmd {
		// Without a window: one would otherwise stay open on the desktop.
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		return cmd
	}
	args := func(script string) []string {
		return []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script}
	}
	return &WindowsShell{
		Command: func(script string) *exec.Cmd { return prepare(exec.Command(exe, args(script)...)) },
		Single: func(ctx context.Context, script string) (string, error) {
			out, err := prepare(exec.CommandContext(ctx, exe, args("$ErrorActionPreference='Stop'; "+script)...)).CombinedOutput()
			text := strings.TrimSpace(string(out))
			if err != nil {
				return text, fmt.Errorf("PowerShell: %w: %s", err, text)
			}
			return text, nil
		},
	}, nil
})
