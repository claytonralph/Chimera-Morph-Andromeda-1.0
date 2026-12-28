// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func macPlan() c.NetworkPlan {
	return c.NetworkPlan{Interface: "utun7", MTU: 1280,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.203.71.2/24"), netip.MustParsePrefix("fd71::2/64")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("10.203.71.0/24"), netip.MustParsePrefix("192.0.2.9/32"), netip.MustParsePrefix("fd99::/64")}}
}

func TestMacNetworkIsSetUpAndUndone(t *testing.T) {
	var ran []string
	run := func(_, path string, args ...string) (string, error) {
		ran = append(ran, path+" "+strings.Join(args, " "))
		return "", nil
	}
	cleanup, err := configureMacNetwork(macPlan(), run)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/sbin/ifconfig utun7 mtu 1280",
		"/sbin/ifconfig utun7 inet 10.203.71.2/24 10.203.71.2 alias",
		"/sbin/ifconfig utun7 inet6 fd71::2/64 alias",
		"/sbin/ifconfig utun7 up",
		"/sbin/route -n add -inet -net 10.203.71.0/24 -interface utun7",
		"/sbin/route -n add -inet -host 192.0.2.9 -interface utun7",
		"/sbin/route -n add -inet6 -net fd99::/64 -interface utun7",
	}
	if !slices.Equal(ran, want) {
		t.Fatalf("ran\n%s\nwant\n%s", strings.Join(ran, "\n"), strings.Join(want, "\n"))
	}
	ran = nil
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if len(ran) != 5 || ran[0] != "/sbin/route -n delete -inet6 -net fd99::/64 -interface utun7" || ran[4] != "/sbin/ifconfig utun7 inet 10.203.71.2 -alias" {
		t.Fatalf("undone by %q", ran)
	}
	if ran = nil; cleanup() != nil || ran != nil {
		t.Fatal("a second cleanup must do nothing")
	}
}

func TestMacNetworkFailureIsUndone(t *testing.T) {
	var ran []string
	run := func(_, path string, args ...string) (string, error) {
		line := path + " " + strings.Join(args, " ")
		ran = append(ran, line)
		if strings.Contains(line, "add -inet -host") {
			return "", errors.New("no")
		}
		return "", nil
	}
	if _, err := configureMacNetwork(macPlan(), run); err == nil {
		t.Fatal("failure hidden")
	}
	if last := ran[len(ran)-1]; last != "/sbin/ifconfig utun7 inet 10.203.71.2 -alias" {
		t.Fatalf("last step %q", last)
	}
	for _, name := range []string{"", "utun", "en0", "utun1;x", "utun123456"} {
		p := macPlan()
		p.Interface = name
		if _, err := configureMacNetwork(p, run); err == nil {
			t.Fatalf("interface %q accepted", name)
		}
	}
}

func TestMacRouteReportsFailuresInWords(t *testing.T) {
	for _, out := range []string{"route: writing to routing socket: File exists\nadd net 0.0.0.0/1: gateway utun4: File exists", "delete host 1.2.3.4: not in table"} {
		if macRouteError(out) == nil {
			t.Fatalf("%q taken for success", out)
		}
	}
	if err := macRouteError("add net 0.0.0.0/1: gateway utun4\n"); err != nil {
		t.Fatal(err)
	}
	if got := MacRouteArgs("add", netip.MustParsePrefix("2001:db8::1/128"), MacVia{Router: netip.MustParseAddr("fe80::1%en0")}); strings.Join(got, " ") != "-n add -inet6 -host 2001:db8::1 fe80::1%en0" {
		t.Fatal(got)
	}
}
