// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
// Package profileimport is the host boundary for the existing legacy profile format.
// It returns only a typed Core model; wire commands are not exposed to callers.
package profileimport

import (
	legacy "chimera.dev/awgadapter/configcompat/profilefields"
	core "chimera.dev/configengine/profile"
)

func ParseConfig(input string) (core.Config, error) { return legacy.ParseModel(input) }
func ValidateApplicationProfile(input string) (core.Config, error) {
	return legacy.ValidateApplicationModel(input, true)
}
func ValidateOrdinaryApplicationProfile(input string) (core.Config, error) {
	return legacy.ValidateApplicationModel(input, false)
}
