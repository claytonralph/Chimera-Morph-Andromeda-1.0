// SPDX-License-Identifier: Apache-2.0

package profile

import (
	"chimera.dev/awgadapter/configcompat/profilefields"
	core "chimera.dev/configengine/profile"
	c "chimera.dev/contracts"
)

// Thin entry points the tests use over the package's live parsing code.

func ParseConfig(input string) (Config, error) { return ParseConfigMode(input) }

func GenerateKeyPair() (KeyPair, error) { return core.GenerateKeyPair() }

func ParseModel(input string) (core.Config, error) { return profilefields.ParseModel(input) }

func ValidateApplicationModel(input string, defaults bool) (core.Config, error) {
	return profilefields.ValidateApplicationModel(input, defaults)
}

func ValidateOrdinaryApplicationProfile(input string) (Config, error) {
	return ValidateApplicationProfileWithDefaults(input, false)
}

func NetworkPlanForProfile(input, iface string) (c.NetworkPlan, error) {
	cfg, err := ParseConfigMode(input)
	if err != nil {
		return c.NetworkPlan{}, err
	}
	return cfg.Model().RestrictedNetworkPlan(iface)
}
