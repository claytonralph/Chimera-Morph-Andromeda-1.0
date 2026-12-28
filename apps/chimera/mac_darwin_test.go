// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestElevationScriptKeepsOddPathsWhole(t *testing.T) {
	odd := `/Applications/It's "odd" \ $(id)/Chimera`
	script := strings.TrimSuffix(elevationScript([]string{"/bin/echo", odd}), " with administrator privileges")
	script = strings.Replace(script, " > /dev/null 2>&1 &", "", 1)
	script = script[:strings.Index(script, " with prompt ")]
	out, err := exec.Command("/usr/bin/osascript", "-e", script).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != odd {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestOnlyChimerasPageIsOpened(t *testing.T) {
	for _, u := range []string{"https://example.com/", "http://127.0.0.1:1/\" & (do shell script \"id\")", "file:///etc/passwd"} {
		if openBrowser(u) == nil {
			t.Fatalf("opened %q", u)
		}
	}
}

func TestAutostartIsACopy(t *testing.T) {
	dir := t.TempDir()
	plist, prog := autostartPlist, autostartCopy
	defer func() { autostartPlist, autostartCopy = plist, prog }()
	autostartPlist, autostartCopy = filepath.Join(dir, "a.plist"), filepath.Join(dir, "tools", "chi & mera")
	if autostartOn() {
		t.Fatal("on before it was switched on")
	}
	if err := copyForAutostart(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(autostartCopy); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatal(info, err)
	}
	if err := os.WriteFile(autostartPlist, []byte(autostartPlistText(autostartCopy)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/bin/plutil", "-extract", "ProgramArguments.0", "raw", autostartPlist).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != autostartCopy {
		t.Fatalf("%v: %s", err, out)
	}
	_ = os.WriteFile(autostartCopy, []byte("older version"), 0o600)
	refreshAutostart()
	if b, _ := os.ReadFile(autostartCopy); len(b) < 1000 {
		t.Fatal("an update left the old copy in place")
	}
	if err := setAutostart(false); err != nil || autostartOn() {
		t.Fatal("still on", err)
	}
	if _, err := os.Stat(autostartCopy); err == nil {
		t.Fatal("the copy stayed")
	}
}
