// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestIPv4GatewayPolicyReviewFingerprint(t *testing.T) {
	const listing = "table inet chimera_ordinary_gateway {\n chain input { }\n}"
	const candidate = "fixture candidate"
	a, err := gatewayPolicyFingerprint(candidate, listing)
	if err != nil || !ValidGatewayPolicyReviewFingerprint(a) {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{candidate + " changed", listing}, {candidate, strings.ReplaceAll(listing, "input", "forward")}} {
		b, err := gatewayPolicyFingerprint(pair[0], pair[1])
		if err != nil || a == b {
			t.Fatal("changed policy matched", err)
		}
	}
	for _, bad := range []string{"", "bad", "table inet foreign { }", listing + " trailing", strings.Repeat("x", linuxIPOutputLimit+1)} {
		if _, err := gatewayPolicyFingerprint(candidate, bad); err == nil {
			t.Fatal("invalid listing accepted")
		}
	}
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("z", 64), strings.Repeat("0", 63)} {
		if ValidGatewayPolicyReviewFingerprint(bad) {
			t.Fatal("invalid fingerprint accepted")
		}
	}
}

func TestIPv4GatewayPolicyReviewObserver(t *testing.T) {
	const listing = "table inet chimera_ordinary_gateway {\n chain input { }\n}"
	const candidate = "fixture candidate"
	expected, err := gatewayPolicyFingerprint(candidate, listing)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"changed", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			current := listing
			var runErr error
			calls := 0
			run := func(args ...string) (string, error) {
				if !reflect.DeepEqual(args, []string{"-s", "-n", "list", "table", "inet", "chimera_ordinary_gateway"}) {
					t.Fatal("unexpected command", args)
				}
				calls++
				return current, runErr
			}
			check, err := newGatewayPolicyReviewObserver(candidate, expected, run)
			if err != nil || calls != 1 {
				t.Fatal(err, calls)
			}
			if err := check(); err != nil {
				t.Fatal(err)
			}
			if mode == "changed" {
				current = strings.ReplaceAll(listing, "input", "forward")
			} else {
				runErr = errors.New("fixture unavailable")
			}
			if err := check(); !errors.Is(err, errGatewayPolicyIntegrity) {
				t.Fatal("changed policy accepted", err)
			}
			current, runErr = listing, nil
			if err := check(); !errors.Is(err, errGatewayPolicyIntegrity) || calls != 3 {
				t.Fatal("retired policy revived", err, calls)
			}
		})
	}
	if check, err := newGatewayPolicyReviewObserver(candidate, strings.Repeat("0", 64), func(...string) (string, error) { return listing, nil }); check != nil || err == nil {
		t.Fatal("unapproved policy admitted")
	}
}
