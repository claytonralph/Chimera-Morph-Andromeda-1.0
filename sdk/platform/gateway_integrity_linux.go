// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
)

var errGatewayPolicyIntegrity = errors.New("reviewed gateway policy snapshot unavailable or changed")

// A snapshot fingerprint binds the exact stateless numeric table listing to
// the generated candidate for the current enrolled peers and interfaces.
// It is not semantic equivalence verification, an attestation of other
// firewall tables, or permission to install or activate forwarding.
func gatewayPolicyFingerprint(candidate, listing string) (string, error) {
	listing = strings.TrimSpace(listing)
	if candidate == "" || len(candidate) > linuxIPOutputLimit || listing == "" || len(listing) > linuxIPOutputLimit ||
		strings.ContainsRune(candidate, 0) || strings.ContainsRune(listing, 0) ||
		!strings.HasPrefix(listing, "table inet chimera_ordinary_gateway {") || !strings.HasSuffix(listing, "}") {
		return "", errGatewayPolicyIntegrity
	}
	sum := sha256.Sum256([]byte("chimera-ordinary-gateway-review-v1\x00" + candidate + "\x00" + listing))
	return hex.EncodeToString(sum[:]), nil
}

func gatewayPolicyListing(run LinuxIPRunner) (string, error) {
	if run == nil {
		return "", errGatewayPolicyIntegrity
	}
	out, err := run("-s", "-n", "list", "table", "inet", "chimera_ordinary_gateway")
	if err != nil {
		return "", errGatewayPolicyIntegrity
	}
	return out, nil
}

// IPv4GatewayPolicyReviewFingerprint exposes a read-only review aid.
// An administrator must separately inspect the actual rules and approve
// the fingerprint. Computing it never authorises the policy.
func IPv4GatewayPolicyReviewFingerprint(candidate string) (string, error) {
	run, err := newTrustedLinuxToolRunner("nft")
	if err != nil {
		return "", err
	}
	listing, err := gatewayPolicyListing(run)
	if err != nil {
		return "", err
	}
	return gatewayPolicyFingerprint(candidate, listing)
}

func ValidGatewayPolicyReviewFingerprint(expected string) bool {
	if len(expected) != 64 || expected != strings.ToLower(expected) {
		return false
	}
	_, err := hex.DecodeString(expected)
	return err == nil
}

// NewIPv4GatewayPolicyReviewObserver checks an independently supplied
// fingerprint before startup and on each later observation. A mismatch
// retires the observer. It never adopts a new digest or repairs a rule.
func NewIPv4GatewayPolicyReviewObserver(candidate, expected string) (func() error, error) {
	if !ValidGatewayPolicyReviewFingerprint(expected) {
		return nil, errGatewayPolicyIntegrity
	}
	run, err := newTrustedLinuxToolRunner("nft")
	if err != nil {
		return nil, err
	}
	return newGatewayPolicyReviewObserver(candidate, expected, run)
}

func newGatewayPolicyReviewObserver(candidate, expected string, run LinuxIPRunner) (func() error, error) {
	if !ValidGatewayPolicyReviewFingerprint(expected) || candidate == "" || run == nil {
		return nil, errGatewayPolicyIntegrity
	}
	var mu sync.Mutex
	failed := false
	check := func() error {
		mu.Lock()
		defer mu.Unlock()
		if failed {
			return errGatewayPolicyIntegrity
		}
		listing, err := gatewayPolicyListing(run)
		if err != nil {
			failed = true
			return errGatewayPolicyIntegrity
		}
		actual, err := gatewayPolicyFingerprint(candidate, listing)
		if err != nil || actual != expected {
			failed = true
			return errGatewayPolicyIntegrity
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, err
	}
	return check, nil
}
