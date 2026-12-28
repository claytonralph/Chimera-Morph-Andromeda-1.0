// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

const opensPage = true

// macHome is the administrator's own folder. Chimera runs as root there, and
// the saved servers must be the same ones however it was started.
const macHome = "/var/root"

func prepareHost() {
	_ = os.Setenv("HOME", macHome)
	refreshAutostart()
}

func isElevated() bool { return os.Geteuid() == 0 }

// relaunchElevated starts Chimera again with administrator rights. macOS asks
// for the password itself; Chimera never sees it.
func relaunchElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{exe, "--elevated"}
	for _, a := range os.Args[1:] {
		// Finder adds a process number of its own.
		if a != "--elevated" && a != "-elevated" && !strings.HasPrefix(a, "-psn") {
			args = append(args, a)
		}
	}
	out, err := exec.Command("/usr/bin/osascript", "-e", elevationScript(args)).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "-128") {
			return errors.New("cancelled")
		}
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func elevationScript(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	command := strings.Join(quoted, " ") + " > /dev/null 2>&1 &"
	return "do shell script " + appleString(command) + " with prompt " + appleString("Chimera needs an administrator to turn the VPN on and off.") + " with administrator privileges"
}

func appleString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// openBrowser shows the page to the person at the screen, in their own browser
// and with their own rights. The address is private, so it goes through a pipe:
// every user of the computer can read command lines.
func openBrowser(target string) error {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || strings.ContainsAny(target, "\"\\\r\n") {
		return errors.New("not a page of Chimera")
	}
	info, err := os.Stat("/dev/console")
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return errors.New("nobody is logged in at the screen")
	}
	uid := strconv.FormatUint(uint64(st.Uid), 10)
	cmd := exec.Command("/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-u", "#"+uid, "/usr/bin/osascript", "-")
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader("open location " + appleString(target) + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
