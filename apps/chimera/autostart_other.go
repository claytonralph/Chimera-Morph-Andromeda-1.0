// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const autostartUnit = "chimera-app.service"

var (
	autostartDir   = "/etc/systemd/system"
	systemctl      = func(args ...string) error { return exec.Command("systemctl", args...).Run() }
	systemdRunning = func() bool { _, err := os.Stat("/run/systemd/system"); return err == nil }
)

func autostartOn() bool {
	_, err := os.Stat(filepath.Join(autostartDir, autostartUnit))
	return err == nil && systemctl("is-enabled", "--quiet", autostartUnit) == nil
}

// setAutostart installs a systemd service, because Chimera needs root rights
// and must be there before anyone logs in.
func setAutostart(on bool) error {
	path := filepath.Join(autostartDir, autostartUnit)
	if !on {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		// Not --now: this may be the service itself.
		err := systemctl("disable", autostartUnit)
		return errors.Join(err, os.Remove(path), systemctl("daemon-reload"))
	}
	if !systemdRunning() {
		return errors.New("starting with the computer needs systemd")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if err := rootOwnedPath(exe); err != nil {
		return err
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	unit := autostartUnitText(exe, os.Getenv("HOME"), config)
	if unit == "" {
		return errors.New("the path of Chimera contains characters systemd cannot use")
	}
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		return err
	}
	return errors.Join(systemctl("daemon-reload"), systemctl("enable", autostartUnit))
}

func autostartUnitText(exe, home, config string) string {
	for _, p := range []string{exe, home, config} {
		if strings.ContainsAny(p, "\n\r\"\\%$'") {
			return ""
		}
	}
	return fmt.Sprintf(`# Written by Chimera ("Start with the computer").
[Unit]
Description=Chimera VPN app
After=network-online.target
Wants=network-online.target

[Service]
ExecStart="%s" --background
Environment="HOME=%s" "XDG_CONFIG_HOME=%s"
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, exe, home, config)
}

func leaveConsole() {}

func writeAdminFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}
