// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"context"
	"errors"
	"fmt"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net/netip"
	"strings"
)

// Generate read-only final checks using the interface index observed before
// setup. Bounded chunks keep Windows command lines below the native limit.
// These checks attest installed settings and address readiness, not routing policy,
// firewall enforcement, or peer reachability.
func windowsNetworkReadbackScripts(plan c.NetworkPlan, index uint32) ([]string, error) {
	if index == 0 {
		return nil, errNetworkPlanReadback
	}
	if err := validate(plan); err != nil {
		return nil, err
	}
	prefix := fmt.Sprintf("$alias = %s; $index = %d; $pending = $false;\n", quotePowerShell(plan.Interface), index)
	if len(plan.Addresses) != 0 {
		prefix += "$addresses = @(Get-NetIPAddress -PolicyStore ActiveStore -ErrorAction Stop);\n"
	}
	if len(plan.Routes) != 0 {
		prefix += "$routes = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop);\n"
	}
	const suffix = "if ($pending) { Write-Output 'PLAN-PENDING' } else { Write-Output 'PLAN-CONFIRMED' }"
	const maxChunk = 10000
	var checks []string
	v4, v6 := networkFamilies(plan)
	if !v4 && !v6 {
		v4, v6 = true, true
	}
	for _, family := range []struct {
		name    string
		enabled bool
	}{{"IPv4", v4}, {"IPv6", v6}} {
		if family.enabled {
			checks = append(checks, fmt.Sprintf(`$s = @(Get-NetIPInterface -InterfaceIndex $index -AddressFamily '%s' -PolicyStore ActiveStore -ErrorAction Stop); if ($s.Count -ne 1 -or $s[0].InterfaceAlias -ne $alias -or $s[0].NlMtu -ne %d) { throw 'Final MTU readback mismatch' };`, family.name, plan.MTU))
		}
	}
	for _, p := range plan.Addresses {
		checks = append(checks, fmt.Sprintf(`$a = @($addresses | Where-Object { $_.IPAddress -eq '%s' }); if ($a.Count -ne 1 -or $a[0].InterfaceIndex -ne $index -or $a[0].InterfaceAlias -ne $alias -or $a[0].PrefixLength -ne %d) { throw 'Final address readback mismatch' }; if ($a[0].AddressState -eq 'Tentative') { $pending = $true } elseif ($a[0].AddressState -ne 'Preferred') { throw 'Final address readiness mismatch' };`, p.Addr(), p.Bits()))
	}
	seen := map[netip.Prefix]bool{}
	for _, route := range plan.Routes {
		p := route.Masked()
		if seen[p] {
			continue
		}
		seen[p] = true
		hop := "0.0.0.0"
		if p.Addr().Is6() {
			hop = "::"
		}
		checks = append(checks, fmt.Sprintf(`$r = @($routes | Where-Object { $_.DestinationPrefix -eq '%s' }); if ($r.Count -ne 1 -or $r[0].InterfaceIndex -ne $index -or $r[0].InterfaceAlias -ne $alias -or $r[0].NextHop -ne '%s') { throw 'Final route readback mismatch' };`, p, hop))
	}
	var scripts []string
	var b strings.Builder
	b.WriteString(prefix)
	for _, check := range checks {
		if b.Len()+len(check)+len(suffix)+2 > maxChunk {
			scripts = append(scripts, b.String()+suffix)
			b.Reset()
			b.WriteString(prefix)
		}
		b.WriteString(check)
		b.WriteByte('\n')
	}
	scripts = append(scripts, b.String()+suffix)
	return scripts, nil
}

func confirmWindowsNetworkPlanContext(ctx context.Context, plan c.NetworkPlan, index uint32, run WindowsRunner) error {
	if run == nil {
		return errNetworkPlanReadback
	}
	scripts, err := windowsNetworkReadbackScripts(plan, index)
	if err != nil {
		return err
	}
	return waitAddressReadiness(ctx, nativeAddressReadinessInterval, func() (bool, error) {
		pending := false
		for _, script := range scripts {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			out, err := run(script)
			if err != nil {
				return false, errors.Join(errNetworkPlanReadback, err)
			}
			switch out {
			case "PLAN-PENDING":
				pending = true
			case "PLAN-CONFIRMED":
			default:
				return false, errNetworkPlanReadback
			}
		}
		return !pending, nil
	})
}
