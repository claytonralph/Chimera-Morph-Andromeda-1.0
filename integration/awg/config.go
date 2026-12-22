// SPDX-License-Identifier: Apache-2.0

// Compatibility aliases for the separately compiled offline profile module.
// Original Chimera contribution.
package awgadapter

import (
	"chimera.dev/awgadapter/configcompat/profile"
	core "chimera.dev/configengine/profile"
)

type InterfaceConfig = profile.InterfaceConfig
type ProfileInterface = core.InterfaceConfig
type PeerConfig = profile.PeerConfig
type PQProfile = profile.PQProfile
type Config = profile.Config
type CarrierConfig = profile.CarrierConfig
type AutopilotProfile = profile.AutopilotProfile
type KeyPair = profile.KeyPair

const maxConfigBytes = profile.MaxConfigBytes

func parseConfig(input string) (Config, error) {
	return profile.ParseConfigMode(input)
}
func validateApplicationProfileWithDefaults(input string, observationDefaults bool) (Config, error) {
	return profile.ValidateApplicationProfileWithDefaults(input, observationDefaults)
}
