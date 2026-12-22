// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	legacy "chimera.dev/chimeraapp/offline/profileimport"
	core "chimera.dev/configengine/profile"
)

func validateProfile(input string) (core.Config, error) {
	cfg, err := legacy.ValidateApplicationProfile(input)
	if err != nil {
		return core.Config{}, err
	}
	return cfg, nil
}
