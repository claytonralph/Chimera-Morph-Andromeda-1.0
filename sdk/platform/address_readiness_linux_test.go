// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"context"
	"encoding/json"
	"errors"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestLinuxAddressReadinessInventory(t *testing.T) {
	plan := c.NetworkPlan{Interface: "chimera0", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.44.0.1/24"), netip.MustParsePrefix("fd44::1/64")}}
	base := `[{"ifindex":42,"ifname":"chimera0","addr_info":[{"family":"inet","local":"10.44.0.1","prefixlen":24,"valid_life_time":4294967295,"preferred_life_time":4294967295},{"family":"inet6","local":"fd44::1","prefixlen":64,"valid_life_time":4294967295,"preferred_life_time":4294967295}]}]`
	for _, tc := range []struct {
		name, old, new string
		ready, fail    bool
	}{
		{"ready", "", "", true, false},
		{"tentative", "\"family\":\"inet6\"", "\"tentative\":true,\"family\":\"inet6\"", false, false},
		{"optimistic", "\"family\":\"inet6\"", "\"optimistic\":true,\"family\":\"inet6\"", false, false},
		{"duplicate", "\"family\":\"inet6\"", "\"dadfailed\":true,\"family\":\"inet6\"", false, true},
		{"deprecated", "\"family\":\"inet6\"", "\"deprecated\":true,\"family\":\"inet6\"", false, true},
		{"expired", "\"valid_life_time\":4294967295", "\"valid_life_time\":0", false, true},
		{"unknown lifetime", "\"preferred_life_time\":4294967295", "\"unknown\":0", false, true},
		{"wrong prefix", "\"prefixlen\":64", "\"prefixlen\":128", false, true},
		{"foreign interface", "\"ifindex\":42", "\"ifindex\":99", false, true},
		{"wrong alias", "chimera0", "other", false, true},
		{"invalid family", "\"inet6\"", "\"inet\"", false, true},
		{"missing address", "fd44::1", "fd44::2", false, true},
		{"invalid output", base, "not json", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := base
			if tc.old != "" {
				data = strings.Replace(data, tc.old, tc.new, 1)
			}
			ready, err := observeLinuxAddressReadiness(plan, 42, func(args ...string) (string, error) {
				if strings.Join(args, " ") != "-j address show dev chimera0" {
					t.Fatal(args)
				}
				return data, nil
			})
			if ready != tc.ready || (err != nil) != tc.fail {
				t.Fatal(ready, err)
			}
		})
	}
}

// Native read-only observation in the current namespace, no TUN, routes,
// firewall changes, elevated access or external traffic required.
func TestLinuxAddressReadinessLiveLoopbackInventory(t *testing.T) {
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Skip("iproute2 unavailable")
	}
	raw, err := exec.Command(ip, "-j", "address", "show", "dev", "lo").Output()
	if err != nil {
		t.Fatal(err)
	}
	var rows []linuxAddressInventory
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) != 1 {
		t.Fatal(err)
	}
	plan := c.NetworkPlan{Interface: "lo", MTU: 1500, Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
	ready, err := parseLinuxAddressReadiness(plan, rows[0].Index, raw)
	if err != nil || !ready {
		t.Fatal(ready, err)
	}
}

func TestLinuxAddressReadinessTransaction(t *testing.T) {
	p := netip.MustParsePrefix("fd44::1/64")
	plan := c.NetworkPlan{Interface: "chimera0", MTU: 1420, Addresses: []netip.Prefix{p}, Routes: []netip.Prefix{netip.MustParsePrefix("fd45::/64")}}
	for _, mode := range []string{"ready", "pending then ready", "duplicate", "late duplicate", "late tentative", "route failure", "deadline", "cancel during route", "cancel during final inventory", "cancel during settings", "cancel during route with cleanup failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			polls, routes, undos := 0, 0, 0
			read := func() (linuxOwnedSettings, error) {
				if mode == "cancel during settings" {
					cancel()
				}
				return linuxOwnedSettings{mtu: 1420, up: true, addresses: map[netip.Prefix]bool{p: true}}, nil
			}
			run := func(args ...string) (string, error) {
				switch strings.Join(args, " ") {
				case "-j address show dev chimera0":
					polls++
					flags := ""
					switch mode {
					case "pending then ready":
						if polls == 1 {
							flags = `"tentative":true,`
						}
					case "duplicate":
						flags = `"dadfailed":true,`
					case "cancel during final inventory":
						if polls == 2 {
							cancel()
						}
					case "late duplicate":
						if polls == 2 {
							flags = `"dadfailed":true,`
						}
					case "late tentative":
						if polls == 2 {
							flags = `"tentative":true,`
						}
					case "deadline":
						cancel()
						flags = `"tentative":true,`
					}
					return `[{"ifindex":42,"ifname":"chimera0","addr_info":[{` + flags + `"family":"inet6","local":"fd44::1","prefixlen":64,"valid_life_time":4294967295,"preferred_life_time":4294967295}]}]`, nil
				case "-6 route show exact fd45::/64":
					routes++
					if strings.HasPrefix(mode, "cancel during route") {
						cancel()
					}
					if mode == "route failure" {
						return "fd45::/64 dev other", nil
					}
					return "fd45::/64 dev chimera0", nil
				default:
					t.Fatal("unexpected operation", args)
					return "", nil
				}
			}
			cleanupFault := errors.New("fixture cleanup failure")
			cleanup, err := confirmAppliedNetworkPlan(onceCleanup(func() error {
				undos++
				if mode == "cancel during route with cleanup failure" {
					return cleanupFault
				}
				return nil
			}), nil, func() error { return confirmReadyLinuxNetworkPlan(ctx, plan, 42, read, run) })
			if mode == "ready" || mode == "pending then ready" {
				want := 2
				if mode == "pending then ready" {
					want = 3
				}
				if err != nil || cleanup == nil || polls != want || routes != 1 || undos != 0 {
					t.Fatal(err, polls, routes, undos)
				}
				if err := cleanup(); err != nil || undos != 1 {
					t.Fatal(err, undos)
				}
			} else {
				if cleanup != nil || !errors.Is(err, errNetworkPlanReadback) || undos != 1 {
					t.Fatal(err, polls, routes, undos)
				}
				if strings.HasPrefix(mode, "cancel during") && !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation not retained", err)
				}
				if mode == "cancel during route with cleanup failure" && !errors.Is(err, cleanupFault) {
					t.Fatal("rollback error lost", err)
				}
				if mode == "cancel during settings" && (routes != 0 || polls != 1) {
					t.Fatal("observation after cancellation", polls, routes)
				}
				if strings.HasPrefix(mode, "cancel during route") && polls != 1 {
					t.Fatal("continued observation after cancellation", polls)
				}
				if (mode == "duplicate" || mode == "deadline") && routes != 0 {
					t.Fatal("route confirmation after failed readiness")
				}
			}
		})
	}
}
