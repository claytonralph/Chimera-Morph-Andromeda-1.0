// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import "chimera.dev/chimeraapp/offline/profileinput"

func missingLocalOwner(value any) bool { return profileinput.MissingLocalOwner(value) }
