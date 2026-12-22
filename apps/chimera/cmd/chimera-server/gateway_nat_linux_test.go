//go:build linux

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"testing"
)

func TestGatewayObservationNeverInstallsNAT(t *testing.T) {
	for _, tc := range []struct {
		observe bool
		egress  string
		want    bool
	}{
		{true, "auto", false}, {true, "eth0", false}, {true, "off", false},
		{false, "off", false}, {false, "auto", true}, {false, "eth0", true},
	} {
		if got := shouldInstallGateway(tc.observe, tc.egress); got != tc.want {
			t.Fatal(tc, got)
		}
	}
	if serverExitCode(errGatewayCleanupIncomplete, false) != exitCleanupUnconfirmed {
		t.Fatal("uncertain gateway ownership permits restart")
	}
}

func TestGatewayExplicitFailureDoesNotDowngrade(t *testing.T) {
	clean := errors.New("gateway unavailable before mutation")
	if gatewayStartupMustStop(false, nil) || gatewayStartupMustStop(true, nil) || gatewayStartupMustStop(false, clean) || !gatewayStartupMustStop(true, clean) || !gatewayStartupMustStop(false, errGatewayCleanupIncomplete) {
		t.Fatal("gateway startup failure policy changed")
	}
}
