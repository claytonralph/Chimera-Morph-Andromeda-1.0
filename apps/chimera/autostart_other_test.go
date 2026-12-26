// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutostartUnitStartsTheAppQuietly(t *testing.T) {
	unit := autostartUnitText("/opt/chi mera/chimera", "/root", "/root/.config")
	for _, want := range []string{`ExecStart="/opt/chi mera/chimera" --background`, `"HOME=/root" "XDG_CONFIG_HOME=/root/.config"`, "WantedBy=multi-user.target", "After=network-online.target"} {
		if !strings.Contains(unit, want) {
			t.Fatalf("missing %q in\n%s", want, unit)
		}
	}
	for _, bad := range []string{"/x\nExecStartPre=/bin/sh", `/x"y`, "/x%n", "/$HOME"} {
		if autostartUnitText(bad, "/root", "/root/.config") != "" {
			t.Fatalf("%q was accepted", bad)
		}
	}
}

func TestAutostartOnlyRunsAProgramOfRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if err := rootOwnedPath("/bin/sh"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "chimera") // below /tmp, which anyone can write to
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := rootOwnedPath(path); err == nil {
		t.Fatal("accepted a program that others can replace")
	}
}

func TestAutostartOffWithoutAServiceIsNoError(t *testing.T) {
	dir, ctl := autostartDir, systemctl
	defer func() { autostartDir, systemctl = dir, ctl }()
	autostartDir = t.TempDir()
	var calls []string
	systemctl = func(args ...string) error { calls = append(calls, strings.Join(args, " ")); return nil }
	if err := setAutostart(false); err != nil || len(calls) != 0 {
		t.Fatal(err, calls)
	}
	path := filepath.Join(autostartDir, autostartUnit)
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !autostartOn() {
		t.Fatal("not seen")
	}
	if err := setAutostart(false); err != nil || autostartOn() {
		t.Fatal("not removed", err)
	}
	if got := strings.Join(calls, ";"); !strings.Contains(got, "disable chimera-app.service;daemon-reload") || strings.Contains(got, "--now") {
		t.Fatal(got)
	}
}
