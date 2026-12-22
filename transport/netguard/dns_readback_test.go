// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

type dnsReadbackRunner struct {
	fakeRunner
	verb, output string
}

func (r *dnsReadbackRunner) Run(ctx context.Context, in []byte, cmd string, args ...string) ([]byte, error) {
	if cmd == "resolvectl" && len(args) == 2 && args[0] == r.verb {
		r.calls = append(r.calls, cmd+" "+strings.Join(args, " "))
		return []byte(r.output), nil
	}
	return r.fakeRunner.Run(ctx, in, cmd, args...)
}
func TestDNSReadbackRejectsUnconfirmedActivation(t *testing.T) {
	for _, tc := range []struct{ name, verb, output string }{
		{"wrong DNS", "dns", "Link 7 (chimera0): 8.8.8.8"},
		{"extra DNS", "dns", "Link 7 (chimera0): 10.9.0.1 8.8.8.8"},
		{"foreign interface", "dns", "Link 7 (eth0): 10.9.0.1"},
		{"zero link index", "dns", "Link 0 (chimera0): 10.9.0.1"},
		{"changed domain link", "domain", "Link 8 (chimera0): ~."},
		{"changed default-route link", "default-route", "Link 8 (chimera0): yes"},
		{"global output", "dns", "Global: 10.9.0.1"},
		{"empty output", "dns", ""},
		{"wrong domain", "domain", "Link 7 (chimera0): example.org"},
		{"default route disabled", "default-route", "Link 7 (chimera0): no"},
		{"multiple records", "dns", "Link 7 (chimera0): 10.9.0.1\nLink 8 (eth0): 8.8.8.8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &dnsReadbackRunner{fakeRunner: fakeRunner{guard: true}, verb: tc.verb, output: tc.output}
			if err := (Operations{R: r}).DNS(valid()); err == nil {
				t.Fatal("accepted unconfirmed resolver settings")
			}
			if !r.guard {
				t.Fatal("lost guard")
			}
			for _, cmd := range r.calls {
				if strings.Contains(cmd, "delete table") {
					t.Fatal("removed guard")
				}
			}
		})
	}
}
func TestDNSReadbackFailureAndReadOnly(t *testing.T) {
	r := &fakeRunner{guard: true, failPrefix: "resolvectl domain chimera0"}
	if err := (Operations{R: r}).VerifyResolvedLink(valid()); err == nil {
		t.Fatal("accepted failed query")
	}
	for _, cmd := range r.calls {
		if len(strings.Fields(cmd)) != 3 || !strings.HasPrefix(cmd, "resolvectl ") {
			t.Fatal("non-read-only operation", cmd)
		}
	}
	r = &fakeRunner{guard: true}
	if err := (Operations{R: r}).VerifyResolvedLink(valid()); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 3 {
		t.Fatal(r.calls)
	}
}

func TestDNSRevertRequiresReadback(t *testing.T) {
	r := &fakeRunner{guard: true}
	if err := (Operations{R: r}).RevertDNS(valid()); err == nil {
		t.Fatal("accepted retained settings after revert")
	}
	if !r.guard {
		t.Fatal("lost guard")
	}
}

func TestDNSClearedReadbackRequiresSameLink(t *testing.T) {
	for _, tc := range []struct {
		name, domain string
		wantErr      bool
	}{
		{"same link", "Link 7 (chimera0):", false},
		{"changed link", "Link 8 (chimera0):", true},
		{"invalid link", "Link 0 (chimera0):", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &clearedDNSRunner{domain: tc.domain}
			err := (Operations{R: r}).VerifyResolvedLinkCleared(valid())
			if (err != nil) != tc.wantErr {
				t.Fatalf("readback error = %v; want error = %v", err, tc.wantErr)
			}
		})
	}
}

type clearedDNSRunner struct{ domain string }

func (r *clearedDNSRunner) Run(_ context.Context, _ []byte, cmd string, args ...string) ([]byte, error) {
	if cmd != "resolvectl" || len(args) != 2 || args[1] != "chimera0" {
		return nil, fmt.Errorf("unexpected readback command: %s %v", cmd, args)
	}
	switch args[0] {
	case "dns":
		return []byte("Link 7 (chimera0):"), nil
	case "domain":
		return []byte(r.domain), nil
	default:
		return nil, fmt.Errorf("unexpected readback verb: %s", args[0])
	}
}
