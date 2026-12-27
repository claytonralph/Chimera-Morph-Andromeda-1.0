// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func ipv6PolicyFixture(t *testing.T, peers ...string) (string, error) {
	t.Helper()
	policy, err := IPv4GatewayServicePolicy("chimera0", "eth0", []netip.Addr{netip.MustParseAddr("10.203.71.2")}, 51831)
	if err != nil {
		t.Fatal(err)
	}
	var six []netip.Addr
	for _, p := range peers {
		six = append(six, netip.MustParseAddr(p))
	}
	return withIPv6Peers(policy, "chimera0", "eth0", six)
}

func TestGatewayIPv6Policy(t *testing.T) {
	policy, err := ipv6PolicyFixture(t, "fd00:1::3", "fd00:1::2")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) int {
		if strings.Count(policy, s) != 1 {
			t.Fatalf("%q occurs %d times in\n%s", s, strings.Count(policy, s), policy)
		}
		return strings.Index(policy, s)
	}
	closed := at(`forward iifname "chimera0" drop`)
	if at(`iifname "chimera0" ip6 daddr { ::/8,`) > at(`iifname "chimera0" oifname "eth0" ip6 saddr { fd00:1::2, fd00:1::3 } ct state { new`) {
		t.Error("private destinations are refused too late")
	}
	if at(`iifname "eth0" oifname "chimera0" ip6 daddr { fd00:1::2, fd00:1::3 } ct state { established, related } accept`) > closed {
		t.Error("replies are refused")
	}
	if at("icmpv6 type echo-request accept") > at(`input iifname "chimera0" drop`) {
		t.Error("ping is refused")
	}
	at("ip6 saddr { fd00:1::2, fd00:1::3 } masquerade")
	if nft, err := exec.LookPath("nft"); err == nil && os.Geteuid() == 0 {
		c := exec.Command(nft, "-c", "-f", "-")
		c.Stdin = strings.NewReader(policy)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v %s", err, out)
		}
	}
	for _, bad := range [][]string{{"2001:db8::2"}, {"fd00:1::2", "fd00:1::2"}, {"10.203.71.2"}, {"fe80::1"}} {
		if _, err := ipv6PolicyFixture(t, bad...); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestIPv6ForwardingKeepsRouterAdvertisements(t *testing.T) {
	type state map[string]string
	ops := func(s state, log *[]string, shared bool, fail string) ipv6ForwardOps {
		return ipv6ForwardOps{
			read: func(n string) (string, error) {
				if v, ok := s[n]; ok {
					return v, nil
				}
				return "", os.ErrNotExist
			},
			write: func(n, v string) error {
				*log = append(*log, n+"="+v)
				if n == fail {
					return errors.New("read-only")
				}
				if _, ok := s[n]; !ok {
					return os.ErrNotExist
				}
				s[n] = v
				return nil
			},
			links:  func() ([]string, error) { return []string{"all", "default", "eth0", "eth1", "lo"}, nil },
			shared: func() bool { return shared },
		}
	}
	fresh := func() state {
		return state{"all/forwarding": "0", "all/accept_ra": "1", "default/accept_ra": "1", "lo/accept_ra": "1", "eth0/accept_ra": "1", "eth1/accept_ra": "0"}
	}
	s, log := fresh(), []string{}
	undo, err := acquireIPv6Forwarding(ops(s, &log, false, ""))
	if err != nil || strings.Join(log, " ") != "eth0/accept_ra=2 all/forwarding=1" {
		t.Fatal(err, log)
	}
	log = nil
	if err := undo(); err != nil || strings.Join(log, " ") != "all/forwarding=0 eth0/accept_ra=1" {
		t.Fatal(err, log)
	}
	s, log = fresh(), nil
	undo, _ = acquireIPv6Forwarding(ops(s, &log, true, ""))
	if err := undo(); err != nil || s["all/forwarding"] != "1" {
		t.Fatal("turned forwarding off under Docker's feet", err)
	}
	s, log = fresh(), nil
	s["all/forwarding"] = "1"
	if undo, err = acquireIPv6Forwarding(ops(s, &log, false, "")); err != nil || undo() != nil || len(log) != 0 {
		t.Fatal("changed a server that forwards already", err, log)
	}
	s, log = fresh(), nil
	if _, err = acquireIPv6Forwarding(ops(s, &log, false, "all/forwarding")); err == nil || s["eth0/accept_ra"] != "1" {
		t.Fatal("a failure left settings changed", err, s)
	}
	if _, err = acquireIPv6Forwarding(ops(state{}, &log, false, "")); err == nil {
		t.Fatal("claims IPv6 on a server without it")
	}
}
