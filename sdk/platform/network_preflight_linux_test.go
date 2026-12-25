// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func TestLinuxNetworkAdmissionPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, foreign, route            string
		missing, unavailable, queryFail bool
		want                            bool
	}{
		{"independent", "192.168.1.1/24", "", false, false, false, true},
		{"foreign subnet", "10.44.6.9/24", "", false, false, false, false},
		{"foreign route subnet", "10.44.7.9/24", "", false, false, false, false},
		{"mapped overlap", "::ffff:10.44.6.9/120", "", false, false, false, false},
		{"foreign exact route", "192.168.1.1/24", "10.44.7.0/24 dev eth0", false, false, false, false},
		{"existing owned route", "192.168.1.1/24", "10.44.7.0/24 dev chimera0", false, false, false, true},
		{"missing tunnel", "192.168.1.1/24", "", true, false, false, false},
		{"inventory failure", "192.168.1.1/24", "", false, true, false, false},
		{"query failure", "192.168.1.1/24", "", false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := c.NetworkPlan{Interface: "chimera0", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.44.6.1/24")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.44.7.0/24")}}
			ifs := []net.Interface{{Index: 1, Name: "eth0"}, {Index: 2, Name: "chimera0"}}
			if tc.missing {
				ifs = ifs[:1]
			}
			err := inspectLinuxNetworkPreflight(p, ifs, func(i net.Interface) ([]net.Addr, error) {
				if tc.unavailable {
					return nil, errors.New("fixture inventory failure")
				}
				if i.Name == "eth0" {
					return []net.Addr{preflightAddr(tc.foreign)}, nil
				}
				return nil, nil
			}, func(args ...string) (string, error) {
				if strings.Join(args, " ") != "-4 route show exact 10.44.7.0/24" {
					t.Fatal("non-read-only preflight operation")
				}
				if tc.queryFail {
					return "", errors.New("fixture query failure")
				}
				return tc.route, nil
			})
			if (err == nil) != tc.want {
				t.Fatal("unexpected preflight result", err)
			}
		})
	}
}

type preflightAddr string

func (a preflightAddr) Network() string { return "ip" }
func (a preflightAddr) String() string  { return string(a) }
