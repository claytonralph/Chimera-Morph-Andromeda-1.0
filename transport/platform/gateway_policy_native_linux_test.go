// SPDX-License-Identifier: Apache-2.0

//go:build linux && chimera_native_acceptance

package platform

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// This exercise is confined to the existing disposable platform namespace.
// It installs only the isolated fixture table; no forwarding sysctl,
// external peer, default route or WAN connection is created.
func TestNativeLinuxGatewayPolicyKernelReadback(t *testing.T) {
	if os.Getenv("CHIMERA_NATIVE_PLATFORM_ACCEPTANCE") != "1" {
		t.Skip("native platform acceptance is opt-in")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated native fixture requires root")
	}
	tunnel := os.Getenv("CHIMERA_NATIVE_TUN")
	if tunnel == "" {
		t.Fatal("missing isolated tunnel fixture")
	}
	peers := []netip.Addr{netip.MustParseAddr("10.203.71.2"), netip.MustParseAddr("10.203.71.3")}
	candidate, err := IPv4GatewayPolicy(tunnel, "chpv0", peers)
	if err != nil {
		t.Fatal(err)
	}
	read, err := newTrustedLinuxToolRunner("nft")
	if err != nil {
		t.Fatal(err)
	}
	before, err := read("-s", "-n", "list", "ruleset")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(before, "chimera_ordinary_gateway") {
		t.Fatal("fixture namespace already contains gateway")
	}
	if err := CheckIPv4GatewayPolicy(tunnel, "chpv0", peers); err != nil {
		t.Fatal("kernel check failed", err)
	}
	after, err := read("-s", "-n", "list", "ruleset")
	if err != nil || after != before {
		t.Fatal("check-only operation changed ruleset", err)
	}
	// Native fixture publication is deliberately not exposed as a production
	// application operation. Namespace teardown is the final cleanup owner.
	install, err := newTrustedLinuxToolRunnerInput("nft", candidate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := install("--file", "-"); err != nil {
		t.Fatal("isolated candidate publication failed", err)
	}
	defer func() {
		if _, err := read("delete", "table", "inet", "chimera_ordinary_gateway"); err != nil {
			t.Error("fixture cleanup failed", err)
		}
		after, err := read("-s", "-n", "list", "ruleset")
		if err != nil || after != before {
			t.Error("unrelated fixture ruleset changed", err)
		}
	}()
	digest, err := IPv4GatewayPolicyReviewFingerprint(candidate)
	if err != nil {
		t.Fatal(err)
	}
	check, err := NewIPv4GatewayPolicyReviewObserver(candidate, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if err := CheckIPv4GatewayPolicy(tunnel, "chpv0", peers); err == nil {
		t.Fatal("existing table collision accepted")
	}
	if _, err := read("delete", "table", "inet", "chimera_ordinary_gateway"); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("missing live table accepted")
	}
	// Restore only the disposable test fixture so cleanup and exact readback
	// can run, while the original observer must remain retired.
	if _, err := install("--file", "-"); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("retired observer revived")
	}
}
