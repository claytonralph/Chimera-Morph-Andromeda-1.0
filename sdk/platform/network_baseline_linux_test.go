// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func TestLinuxNetworkBaselineRestoration(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mtu      int
		up, fail bool
	}{
		{"down", 1500, false, false},
		{"up", 1500, true, false},
		{"same mtu", 1420, false, false},
		{"rollback", 1500, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := c.NetworkPlan{Interface: "chimera0", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.44.6.1/24")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.44.7.0/24")}}
			var calls []string
			cleanup, err := configureLinuxNetwork(plan, func(args ...string) (string, error) {
				cmd := strings.Join(args, " ")
				calls = append(calls, cmd)
				if tc.fail && strings.Contains(cmd, "route show") {
					return "", errors.New("fixture query failure")
				}
				return "", nil
			}, tc.mtu, tc.up)
			if tc.fail {
				if err == nil || cleanup != nil {
					t.Fatal("failure not propagated")
				}
			} else {
				if err != nil || cleanup == nil {
					t.Fatal(err)
				}
				if err := cleanup(); err != nil {
					t.Fatal(err)
				}
			}
			want := []string{}
			if tc.mtu != 1420 {
				want = append(want, "link set dev chimera0 mtu 1420")
			}
			want = append(want, "address add 10.44.6.1/24 dev chimera0")
			if !tc.up {
				want = append(want, "link set dev chimera0 up")
			}
			want = append(want, "-4 route show exact 10.44.7.0/24")
			if !tc.fail {
				want = append(want, "-4 route add 10.44.7.0/24 dev chimera0", "-4 route del 10.44.7.0/24 dev chimera0")
			}
			if !tc.up {
				want = append(want, "link set dev chimera0 down")
			}
			want = append(want, "address del 10.44.6.1/24 dev chimera0")
			if tc.mtu != 1420 {
				want = append(want, "link set dev chimera0 mtu 1500")
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatal("unexpected native operations", calls, want)
			}
		})
	}
}
