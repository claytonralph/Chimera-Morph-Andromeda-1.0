// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestAutostartTaskIsWellFormed(t *testing.T) {
	text := autostartXML(`C:\Program Files\A & B\chimera.exe`, "S-1-5-21-1")
	var task struct {
		Principals struct {
			Principal struct{ UserId, RunLevel string }
		}
		Actions struct {
			Exec struct{ Command, Arguments string }
		}
	}
	d := xml.NewDecoder(strings.NewReader(strings.Replace(text, "UTF-16", "UTF-8", 1)))
	if err := d.Decode(&task); err != nil {
		t.Fatal(err)
	}
	if task.Actions.Exec.Command != `C:\Program Files\A & B\chimera.exe` || task.Actions.Exec.Arguments != "--background" || task.Principals.Principal.UserId != "S-1-5-21-1" || task.Principals.Principal.RunLevel != "HighestAvailable" {
		t.Fatalf("%+v", task)
	}
}

func TestAutostartNeedsTheInstalledApp(t *testing.T) {
	if err := setAutostart(true); err == nil || !strings.Contains(err.Error(), "install Chimera first") {
		_ = setAutostart(false)
		t.Fatal(err)
	}
}
