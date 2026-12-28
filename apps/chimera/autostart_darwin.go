// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Starting with the computer uses a copy of Chimera in a folder of root. The
// app itself belongs to the user who put it into Applications, and a program
// that the user's other programs could replace must not run as root by itself.
var (
	autostartPlist = "/Library/LaunchDaemons/dev.chimera.app.plist"
	autostartCopy  = "/Library/PrivilegedHelperTools/dev.chimera.app"
)

func autostartOn() bool {
	_, err := os.Stat(autostartPlist)
	return err == nil
}

func setAutostart(on bool) error {
	if !on {
		var errs []error
		for _, p := range []string{autostartPlist, autostartCopy} {
			if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	if err := copyForAutostart(); err != nil {
		return err
	}
	if err := rootOwnedPath(autostartCopy); err != nil {
		return err
	}
	// macOS reads it when the computer starts next time.
	return replaceFile(autostartPlist, []byte(autostartPlistText(autostartCopy)), 0o644)
}

// refreshAutostart gives the copy the version of the app that was opened last.
func refreshAutostart() {
	if autostartOn() {
		_ = copyForAutostart()
	}
}

func copyForAutostart() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if exe == autostartCopy {
		return nil
	}
	now, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(autostartCopy); err == nil && bytes.Equal(old, now) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(autostartCopy), 0o755); err != nil {
		return err
	}
	return replaceFile(autostartCopy, now, 0o755)
}

// replaceFile never leaves half a file, and works while the old one runs.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".chimera-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Chmod(mode), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func autostartPlistText(exe string) string {
	var path bytes.Buffer
	_ = xml.EscapeText(&path, []byte(exe))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>dev.chimera.app</string>
	<key>ProgramArguments</key><array><string>%s</string><string>--background</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
	<key>ThrottleInterval</key><integer>5</integer>
</dict>
</plist>
`, path.String())
}
