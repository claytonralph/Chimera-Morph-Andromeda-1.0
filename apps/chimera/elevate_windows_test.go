// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
//go:build windows

package main

import "testing"

func TestElevatedParametersPreserveArguments(t *testing.T) {
	got := elevatedParameters([]string{"-interface", "Wi-Fi 2", "-no-browser", `C:\Program Files\Chimera\profile.conf`, `quote"inside`, "--elevated"})
	want := `--elevated -interface "Wi-Fi 2" -no-browser "C:\Program Files\Chimera\profile.conf" quote\"inside`
	if got != want {
		t.Fatalf("elevatedParameters() = %q, want %q", got, want)
	}
}
