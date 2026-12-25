// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

func TestIPv4GatewayPolicyKernelCheck(t *testing.T) {
	peers := []netip.Addr{netip.MustParseAddr("10.203.71.2")}
	want, err := IPv4GatewayPolicy("chimera0", "eth0", peers)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"ok", "open failure", "kernel failure", "missing runner", "invalid profile"} {
		t.Run(mode, func(t *testing.T) {
			egress := "eth0"
			if mode == "invalid profile" {
				egress = "chimera0"
			}
			opened, calls := 0, 0
			err := checkIPv4GatewayPolicy("chimera0", egress, peers, func(candidate string) (LinuxIPRunner, error) {
				opened++
				if candidate != want {
					t.Fatal("unexpected generated candidate")
				}
				if mode == "open failure" {
					return nil, errors.New("fixture failure")
				}
				if mode == "missing runner" {
					return nil, nil
				}
				return func(args ...string) (string, error) {
					calls++
					if !reflect.DeepEqual(args, []string{"--check", "--file", "-"}) {
						t.Fatal("unexpected mutation command", args)
					}
					if mode == "kernel failure" {
						return "", errors.New("fixture failure")
					}
					return "", nil
				}, nil
			})
			if (err == nil) != (mode == "ok") {
				t.Fatal("unexpected result", err)
			}
			if mode == "invalid profile" && opened != 0 {
				t.Fatal("invalid policy opened native executor")
			}
			if calls > 1 {
				t.Fatal("kernel check replay")
			}
		})
	}
}
