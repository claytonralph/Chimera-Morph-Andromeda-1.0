// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	coreprofile "chimera.dev/configengine/profile"
	c "chimera.dev/contracts"

	"chimera.dev/awgadapter/configcompat/profile"
)

// Convenience entry points the tests use. They wrap the session's own
// parsing and carrier code and are not part of the shipped binaries.

func ParseConfig(input string) (Config, error) { return parseConfig(input) }

func GenerateKeyPair() (KeyPair, error) { return coreprofile.GenerateKeyPair() }

func ValidateApplicationProfile(input string) (Config, error) {
	return validateApplicationProfileWithDefaults(input, true)
}

func ValidateOrdinaryApplicationProfile(input string) (Config, error) {
	return validateApplicationProfileWithDefaults(input, false)
}

func NetworkPlanForProfile(input, iface string) (c.NetworkPlan, error) {
	cfg, err := parseConfig(input)
	if err != nil {
		return c.NetworkPlan{}, err
	}
	return cfg.Model().RestrictedNetworkPlan(iface)
}

func startManagedCarrier(cfg Config) (*managedCarrier, error) {
	return startManagedCarrierWithLog(cfg, nil)
}

const maxAllowedPrefixes = profile.MaxAllowedPrefixes
