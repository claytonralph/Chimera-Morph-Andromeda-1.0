// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net/netip"
	"strings"
	"testing"
)

func TestLinuxNetworkFinalReadback(t *testing.T) {
	p := c.NetworkPlan{Interface: "chimera0", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.44.0.1/24"), netip.MustParsePrefix("fd44::1/64")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.45.0.0/24"), netip.MustParsePrefix("fd45::/64"), netip.MustParsePrefix("fd45::1/64")}}
	for _, phase := range []string{"success", "mtu", "down", "address", "route absent", "route changed", "route ambiguous", "read failure", "late change"} {
		t.Run(phase, func(t *testing.T) {
			reads, routes := 0, 0
			err := confirmLinuxNetworkPlan(p, func() (linuxOwnedSettings, error) {
				reads++
				s := linuxOwnedSettings{mtu: p.MTU, up: true, addresses: map[netip.Prefix]bool{p.Addresses[0]: true, p.Addresses[1]: true}}
				switch phase {
				case "mtu":
					s.mtu--
				case "down":
					s.up = false
				case "address":
					delete(s.addresses, p.Addresses[1])
				case "read failure":
					return s, errors.New("fixture read")
				case "late change":
					if reads == 2 {
						s.up = false
					}
				}
				return s, nil
			}, func(args ...string) (string, error) {
				routes++
				if len(args) != 5 || args[1] != "route" || args[2] != "show" || args[3] != "exact" {
					t.Fatal(args)
				}
				if routes == 1 && args[0] != "-4" || routes == 2 && args[0] != "-6" {
					t.Fatal(args)
				}
				if routes == 2 {
					switch phase {
					case "route absent":
						return "", nil
					case "route changed":
						return args[4] + " dev other", nil
					case "route ambiguous":
						return args[4] + " dev chimera0\n" + args[4] + " dev other", nil
					}
				}
				return args[4] + " dev chimera0", nil
			})
			if (err == nil) != (phase == "success") {
				t.Fatal(err)
			}
			if phase == "success" && (reads != 2 || routes != 2) {
				t.Fatal(reads, routes)
			}
		})
	}
}

func TestLinuxNetworkTransactionFinalMismatchRollsBack(t *testing.T) {
	for _, bad := range []bool{false, true} {
		p := c.NetworkPlan{Interface: "chimera0", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.44.0.1/24")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.45.0.0/24")}}
		state := linuxOwnedSettings{mtu: 1500, addresses: map[netip.Prefix]bool{}}
		route := false
		read := func() (linuxOwnedSettings, error) { return state, nil }
		run := func(args ...string) (string, error) {
			switch strings.Join(args, " ") {
			case "link set dev chimera0 mtu 1420":
				state.mtu = 1420
			case "link set dev chimera0 mtu 1500":
				state.mtu = 1500
			case "link set dev chimera0 up":
				state.up = true
			case "link set dev chimera0 down":
				state.up = false
			case "address add 10.44.0.1/24 dev chimera0":
				state.addresses[p.Addresses[0]] = true
			case "address del 10.44.0.1/24 dev chimera0":
				delete(state.addresses, p.Addresses[0])
			case "-4 route add 10.45.0.0/24 dev chimera0":
				route = true
			case "-4 route del 10.45.0.0/24 dev chimera0":
				route = false
			case "-4 route show exact 10.45.0.0/24":
				if route {
					return "10.45.0.0/24 dev chimera0", nil
				}
			default:
				t.Fatal(args)
			}
			return "", nil
		}
		cleanup, err := configureLinuxNetwork(p, run, state.mtu, state.up)
		cleanup, err = confirmAppliedNetworkPlan(cleanup, err, func() error {
			return confirmLinuxNetworkPlan(p, read, func(args ...string) (string, error) {
				if bad {
					return "", errors.New("late readback unavailable")
				}
				return run(args...)
			})
		})
		if bad {
			if cleanup != nil || !errors.Is(err, errNetworkPlanReadback) {
				t.Fatal(err)
			}
		} else {
			if err != nil || cleanup == nil || !route || !state.up {
				t.Fatal(err)
			}
			if first, second := cleanup(), cleanup(); first != nil || second != nil {
				t.Fatal("cleanup failed")
			}
		}
		if route || state.up || state.mtu != 1500 || len(state.addresses) != 0 {
			t.Fatal("cleanup incomplete", state, route)
		}
	}
}
