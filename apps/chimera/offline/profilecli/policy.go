// SPDX-License-Identifier: Apache-2.0

package profilecli

import (
	"chimera.dev/configengine/ordinarypolicy"
	core "chimera.dev/configengine/profile"
)

// Project typed application settings without passing key material to policy.
func PolicyProfile(c core.Config) ordinarypolicy.Profile { return c.OrdinaryPolicy() }
