// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestLinuxIPExecutableLifetime(t *testing.T) {
	const path = "/usr/sbin/ip"
	original := linuxExecutableInfo{mode: 0755, uid: 0, device: 1, inode: 2}
	for _, when := range []string{"before", "during", "unavailable"} {
		t.Run(when, func(t *testing.T) {
			current := original
			var inspectErr error
			calls := 0
			run := pinLinuxIPRunner(path, original, func(string) (string, linuxExecutableInfo, error) { return path, current, inspectErr }, func(string, ...string) (string, error) {
				calls++
				if when == "during" {
					current.inode++
				}
				return "fixture", nil
			})
			if when == "before" {
				current.inode++
			}
			if when == "unavailable" {
				inspectErr = os.ErrNotExist
			}
			if out, err := run("fixture"); out != "" || !errors.Is(err, errLinuxIPTrust) {
				t.Fatal("trust loss admitted", err)
			}
			want := 0
			if when == "during" {
				want = 1
			}
			current, inspectErr = original, nil
			if _, err := run("fixture"); !errors.Is(err, errLinuxIPTrust) || calls != want {
				t.Fatal("retired executable revived", err, calls)
			}
		})
	}
}

func TestLinuxIPOutputBound(t *testing.T) {
	var out linuxIPOutput
	if n, err := out.Write([]byte(strings.Repeat("a", linuxIPOutputLimit))); err != nil || n != linuxIPOutputLimit || out.overflow {
		t.Fatal("valid output rejected")
	}
	if n, err := out.Write([]byte("extra")); err != nil || n != 5 || !out.overflow || out.data.Len() != linuxIPOutputLimit {
		t.Fatal("output bound not retained")
	}
}
