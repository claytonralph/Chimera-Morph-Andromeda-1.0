// SPDX-License-Identifier: Apache-2.0

// Package platform contains OS-native network executors. It does not import a
// VPN backend, make route policy, or grant privileged/protected activation.
package platform

import (
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"strings"
)

type Configurator struct{}

var _ c.NetworkConfigurator = Configurator{}

func validate(plan c.NetworkPlan) error { return c.ValidateNetworkPlan(plan) }

func networkFamilies(plan c.NetworkPlan) (bool, bool) { return c.NetworkFamilies(plan) }

// PowerShell single-quoted string literals escape a quote by doubling it.
// The interface name comes from the owned native adapter, not shell grammar.
func quotePowerShell(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }
