// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package platform

import (
	"errors"
	"net/netip"
)

var errGatewayPolicyCheck = errors.New("ordinary gateway policy kernel check failed")

// CheckIPv4GatewayPolicy asks nftables to validate a newly generated,
// ordinary IPv4 gateway transaction without committing it. This does not
// create a table, change forwarding, verify packet delivery or establish
// compatibility with other administrator-owned firewall policies.
func CheckIPv4GatewayPolicy(tunnel, egress string, peers []netip.Addr) error {
	return checkIPv4GatewayPolicy(tunnel, egress, peers, func(candidate string) (LinuxIPRunner, error) {
		return newTrustedLinuxToolRunnerInput("nft", candidate)
	})
}

func checkIPv4GatewayPolicy(tunnel, egress string, peers []netip.Addr, open func(string) (LinuxIPRunner, error)) error {
	candidate, err := IPv4GatewayPolicy(tunnel, egress, peers)
	if err != nil {
		return err
	}
	if open == nil {
		return errGatewayPolicyCheck
	}
	run, err := open(candidate)
	if err != nil || run == nil {
		return errGatewayPolicyCheck
	}
	if _, err := run("--check", "--file", "-"); err != nil {
		return errGatewayPolicyCheck
	}
	return nil
}
