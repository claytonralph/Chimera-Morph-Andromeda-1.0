// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profilefields

import (
	core "chimera.dev/configengine/profile"
	"net/netip"
)

func DefaultLikePrefix(p netip.Prefix) bool { return core.DefaultLikePrefix(p) }
