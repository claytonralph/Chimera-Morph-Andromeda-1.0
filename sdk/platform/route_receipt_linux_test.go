// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"strings"
	"testing"
)

func TestLinuxExistingRouteCompensationReceipts(t *testing.T) {
	for _, mode := range []string{"normal", "linkdown", "preexisting", "changed", "missing", "query failure", "failed add readback", "failed delete readback", "delete failure"} {
		t.Run(mode, func(t *testing.T) {
			original := "10.44.7.0/24 dev chimera0 scope link"
			if mode == "linkdown" {
				original += " linkdown"
			}
			current := ""
			if mode == "preexisting" {
				current = original
			}
			adds, deletes := 0, 0
			failRead := false
			run := guardLinuxRouteCompensations("chimera0", func(args ...string) (string, error) {
				switch strings.Join(args, " ") {
				case "-4 route show exact 10.44.7.0/24":
					if failRead {
						return "", errors.New("fixture read failed")
					}
					return current, nil
				case "-4 route add 10.44.7.0/24 dev chimera0":
					adds++
					current = original
					if mode == "failed add readback" {
						failRead = true
					}
					return "", nil
				case "-4 route del 10.44.7.0/24 dev chimera0":
					deletes++
					if mode == "delete failure" {
						return "", errors.New("fixture deletion failed")
					}
					current = ""
					if mode == "failed delete readback" {
						failRead = true
					}
					return "", nil
				default:
					t.Fatal("unexpected command", args)
					return "", nil
				}
			})
			add := []string{"-4", "route", "add", "10.44.7.0/24", "dev", "chimera0"}
			del := []string{"-4", "route", "del", "10.44.7.0/24", "dev", "chimera0"}
			_, err := run(add...)
			if mode == "preexisting" || mode == "failed add readback" {
				if err == nil {
					t.Fatal("unconfirmed addition accepted")
				}
				if mode == "preexisting" && adds != 0 {
					t.Fatal("existing route modified")
				}
				if _, err := run(del...); err == nil || deletes != 0 {
					t.Fatal("unowned route deleted")
				}
				return
			}
			if err != nil || adds != 1 {
				t.Fatal("fixture creation failed", err)
			}
			switch mode {
			case "changed":
				current = "10.44.7.0/24 dev chimera0 scope link metric 20"
			case "missing":
				current = ""
			case "query failure":
				failRead = true
			}
			_, err = run(del...)
			if (err == nil) != (mode == "normal" || mode == "linkdown") {
				t.Fatal("incorrect cleanup classification", err)
			}
			wantDeletes := 1
			if mode == "changed" || mode == "missing" || mode == "query failure" {
				wantDeletes = 0
			}
			if deletes != wantDeletes {
				t.Fatal("incorrect deletion count", deletes)
			}
			current = original
			failRead = false
			if _, err := run(del...); err == nil || deletes != wantDeletes {
				t.Fatal("retired receipt replayed")
			}
		})
	}
}
