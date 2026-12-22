// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestLinuxOwnedSettingsCompensation(t *testing.T) {
	p := netip.MustParsePrefix("10.44.6.1/24")
	for _, mode := range []string{"normal", "changed mtu", "missing address", "changed link", "read failure", "failed readback", "preexisting address"} {
		t.Run(mode, func(t *testing.T) {
			current := linuxOwnedSettings{mtu: 1500, addresses: map[netip.Prefix]bool{}}
			if mode == "preexisting address" {
				current.addresses[p] = true
			}
			read := func() (linuxOwnedSettings, error) {
				if mode == "read failure" && current.up {
					return linuxOwnedSettings{}, errors.New("fixture read failure")
				}
				copy := linuxOwnedSettings{mtu: current.mtu, up: current.up, addresses: map[netip.Prefix]bool{}}
				for p, v := range current.addresses {
					copy.addresses[p] = v
				}
				return copy, nil
			}
			baseline, _ := read()
			var calls []string
			run := guardLinuxOwnedSettings("chimera0", baseline, read, func(args ...string) (string, error) {
				cmd := strings.Join(args, " ")
				calls = append(calls, cmd)
				switch cmd {
				case "link set dev chimera0 mtu 1420":
					if mode != "failed readback" {
						current.mtu = 1420
					}
				case "link set dev chimera0 mtu 1500":
					current.mtu = 1500
				case "link set dev chimera0 up":
					current.up = true
				case "link set dev chimera0 down":
					current.up = false
				case "address add 10.44.6.1/24 dev chimera0":
					current.addresses[p] = true
				case "address del 10.44.6.1/24 dev chimera0":
					delete(current.addresses, p)
				default:
					t.Fatal("unexpected mutation", cmd)
				}
				return "", nil
			})
			call := func(s string) error { _, err := run(strings.Fields(s)...); return err }
			if mode == "preexisting address" {
				if err := call("address add 10.44.6.1/24 dev chimera0"); err == nil || len(calls) != 0 {
					t.Fatal("existing address adopted")
				}
				return
			}
			err := call("link set dev chimera0 mtu 1420")
			if mode == "failed readback" {
				if err == nil {
					t.Fatal("unconfirmed mutation accepted")
				}
				if err := call("link set dev chimera0 mtu 1500"); err == nil || len(calls) != 1 {
					t.Fatal("unowned MTU restored")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := call("address add 10.44.6.1/24 dev chimera0"); err != nil {
				t.Fatal(err)
			}
			err = call("link set dev chimera0 up")
			if mode == "read failure" {
				if err == nil {
					t.Fatal("unconfirmed link change accepted")
				}
				if err := call("link set dev chimera0 down"); err == nil || len(calls) != 3 {
					t.Fatal("unknown link state modified")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "changed mtu":
				current.mtu = 1300
			case "missing address":
				delete(current.addresses, p)
			case "changed link":
				current.up = false
			}
			for _, v := range []struct{ cmd, blocked string }{
				{"link set dev chimera0 down", "changed link"},
				{"address del 10.44.6.1/24 dev chimera0", "missing address"},
				{"link set dev chimera0 mtu 1500", "changed mtu"},
			} {
				n := len(calls)
				err := call(v.cmd)
				if (err != nil) != (mode == v.blocked) {
					t.Fatal("incorrect compensation", v.cmd, err)
				}
				if mode == v.blocked && len(calls) != n {
					t.Fatal("changed setting mutated")
				}
			}
			if mode == "changed mtu" && current.mtu != 1300 {
				t.Fatal("administrator MTU overwritten")
			}
			if mode == "normal" && (current.mtu != 1500 || current.up || current.addresses[p]) {
				t.Fatal("baseline not restored")
			}
			if err := call("address del 10.44.6.1/24 dev chimera0"); err == nil {
				t.Fatal("receipt replay accepted")
			}
		})
	}
}
