// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"errors"
	"fmt"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"strconv"
	"strings"
	"sync"
)

// WindowsRunner executes one native command with a bounded deadline.
type WindowsRunner func(string) (string, error)

// Both setup and compensation share the same sticky identity guard. A
// failed observation never permits later commands on a reused alias.
// Checking before and after each command narrows, but cannot eliminate,
// the race between observation and native execution.
func guardWindowsNetworkRunners(verify func() error, setup, undo WindowsRunner) (WindowsRunner, WindowsRunner) {
	var mu sync.Mutex
	var retired error
	check := func() error {
		if retired == nil {
			retired = verify()
		}
		return retired
	}
	wrap := func(run WindowsRunner) WindowsRunner {
		return func(script string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			if err := check(); err != nil {
				return "", err
			}
			out, err := run(script)
			if identityErr := check(); identityErr != nil {
				return "", errors.Join(err, identityErr)
			}
			return out, err
		}
	}
	return wrap(setup), wrap(undo)
}

// Native owners supply the index observed before setup. Injectable callers
// without native identity retain their original contract.
func configureWindowsNetworkAtIndex(plan c.NetworkPlan, runOutput, undoOutput WindowsRunner, expectedIndex uint32) (func() error, error) {
	if err := validate(plan); err != nil {
		return nil, err
	}
	iface := plan.Interface
	type undoOperation struct {
		script   string
		expected string
	}
	undo := make([]undoOperation, 0, len(plan.Addresses)+len(plan.Routes)+2)
	if runOutput == nil || undoOutput == nil {
		return nil, errors.New("native runner unavailable")
	}
	rollback := func() error {
		var failures []error
		for i := len(undo) - 1; i >= 0; i-- {
			if result, err := undoOutput(undo[i].script); err != nil {
				failures = append(failures, err)
			} else if undo[i].expected != "" && result != undo[i].expected {
				failures = append(failures, errors.New("native MTU restoration unconfirmed"))
			}
		}
		return errors.Join(failures...)
	}
	qiface := quotePowerShell(iface)
	for _, addr := range plan.Addresses {
		result, err := runOutput(windowsAddressCreateScript(qiface, addr.Addr().String(), addr.Bits()))
		if err != nil {
			return nil, SetupFailure(err, errors.Join(errors.New("native address operation outcome unconfirmed"), rollback()))
		}
		if result == "CONFLICT" {
			return nil, SetupFailure(errors.New("native address conflict"), rollback())
		}
		index, ok := windowsCreatedRouteIndex(result)
		if !ok || (expectedIndex != 0 && index != expectedIndex) {
			return nil, SetupFailure(errors.New("unexpected native address result"), errors.Join(errors.New("native address ownership unconfirmed"), rollback()))
		}
		undo = append(undo, undoOperation{script: windowsAddressRemoveScript(qiface, addr.Addr().String(), addr.Bits(), index)})
	}
	if len(plan.Routes) > 0 {
		seen := map[string]bool{}
		for _, prefix := range plan.Routes {
			key := prefix.Masked().String()
			if seen[key] {
				continue
			}
			seen[key] = true
			nextHop := "0.0.0.0"
			if prefix.Addr().Is6() {
				nextHop = "::"
			}
			script := windowsRouteCreateScript(qiface, key, nextHop)
			result, err := runOutput(script)
			if err != nil {
				return nil, SetupFailure(err, errors.Join(errors.New("native route operation outcome unconfirmed"), rollback()))
			}
			switch result {
			case "EXISTING":
			case "CONFLICT":
				return nil, SetupFailure(errors.New("native route conflict"), rollback())
			default:
				index, ok := windowsCreatedRouteIndex(result)
				if !ok || (expectedIndex != 0 && index != expectedIndex) {
					// An interrupted or ambiguous readback may have created a route.
					// Do not guess its identity or delete a potentially foreign route.
					return nil, SetupFailure(errors.New("unexpected native route result"), errors.Join(errors.New("native route ownership unconfirmed"), rollback()))
				}
				undo = append(undo, undoOperation{script: windowsRouteRemoveScript(qiface, key, nextHop, index)})
			}
		}
	}
	// Do not require an unused address family to exist on the host. A
	// requested family still fails closed if native configuration fails.
	v4, v6 := networkFamilies(plan)
	if !v4 && !v6 { // Preserve the interface-only plan's existing behaviour.
		v4, v6 = true, true
	}
	// Record each family's prior MTU before mutating it. A failure in the
	// second family must not leave the first family's change unowned.
	for _, family := range []struct {
		name      string
		requested bool
	}{{"IPv4", v4}, {"IPv6", v6}} {
		if !family.requested {
			continue
		}
		result, err := runOutput(windowsMTUReadScript(qiface, family.name))
		if err != nil {
			return nil, SetupFailure(err, rollback())
		}
		index, previous, ok := windowsMTUReceipt(result)
		if !ok || (expectedIndex != 0 && index != expectedIndex) {
			return nil, SetupFailure(errors.New("native MTU baseline unconfirmed"), rollback())
		}
		if previous == plan.MTU {
			continue
		}
		// Install compensation before the write, since an interrupted command
		// may have taken effect. Restore only from the expected owned value.
		undo = append(undo, undoOperation{script: windowsMTUChangeScript(qiface, family.name, index, plan.MTU, previous), expected: "MTU-CONFIRMED"})
		result, err = runOutput(windowsMTUChangeScript(qiface, family.name, index, previous, plan.MTU))
		if err != nil {
			return nil, SetupFailure(err, rollback())
		}
		if result != "MTU-CONFIRMED" {
			return nil, SetupFailure(errors.New("native MTU readback unconfirmed"), rollback())
		}
	}
	return onceCleanup(rollback), nil
}

// A creation receipt binds compensation to the interface index read back from
// the created active-store route, not merely a reusable display name.
func windowsCreatedRouteIndex(result string) (uint32, bool) {
	raw, ok := strings.CutPrefix(result, "CREATED:")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	return uint32(n), err == nil && n != 0 && strconv.FormatUint(n, 10) == raw
}

func windowsRouteCreateScript(qiface, prefix, hop string) string {
	return fmt.Sprintf(`$alias = %s; $prefix = '%s'; $hop = '%s';
$existing = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq $prefix });
if ($existing.Count -gt 0) {
    if ($existing.Count -eq 1 -and $existing[0].InterfaceAlias -eq $alias -and $existing[0].NextHop -eq $hop) { Write-Output 'EXISTING' } else { Write-Output 'CONFLICT' }
} else {
    New-NetRoute -InterfaceAlias $alias -DestinationPrefix $prefix -NextHop $hop -PolicyStore ActiveStore -RouteMetric 5 -ErrorAction Stop | Out-Null;
    $readback = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq $prefix });
    if ($readback.Count -ne 1 -or $readback[0].InterfaceAlias -ne $alias -or $readback[0].NextHop -ne $hop -or $readback[0].RouteMetric -ne 5 -or $readback[0].InterfaceIndex -le 0) { throw 'Created route readback unconfirmed' };
    Write-Output ('CREATED:' + $readback[0].InterfaceIndex)
}`, qiface, prefix, hop)
}

func windowsRouteRemoveScript(qiface, prefix, hop string, index uint32) string {
	return fmt.Sprintf(`$alias = %s; $prefix = '%s'; $hop = '%s'; $index = %d;
$owned = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq $index -and $_.DestinationPrefix -eq $prefix });
if ($owned.Count -gt 0) {
    if ($owned.Count -ne 1 -or $owned[0].InterfaceAlias -ne $alias -or $owned[0].NextHop -ne $hop -or $owned[0].RouteMetric -ne 5) { throw 'Route identity changed; refusing removal' };
    $owned[0] | Remove-NetRoute -Confirm:$false -ErrorAction Stop;
    $remaining = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq $index -and $_.DestinationPrefix -eq $prefix });
    if ($remaining.Count -ne 0) { throw 'Route removal readback unconfirmed' }
}`, qiface, prefix, hop, index)
}

// Address creation must not adopt a pre-existing address. A receipt binds
// cleanup to the interface index and prefix read back from ActiveStore.
func windowsAddressCreateScript(qiface, address string, bits int) string {
	return fmt.Sprintf(`$alias = %s; $address = '%s'; $bits = %d;
$existing = @(Get-NetIPAddress -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.IPAddress -eq $address });
if ($existing.Count -gt 0) { Write-Output 'CONFLICT' } else {
    New-NetIPAddress -InterfaceAlias $alias -IPAddress $address -PrefixLength $bits -PolicyStore ActiveStore -ErrorAction Stop | Out-Null;
    $readback = @(Get-NetIPAddress -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.IPAddress -eq $address });
    if ($readback.Count -ne 1 -or $readback[0].InterfaceAlias -ne $alias -or $readback[0].PrefixLength -ne $bits -or $readback[0].InterfaceIndex -le 0) { throw 'Created address readback unconfirmed' };
    Write-Output ('CREATED:' + $readback[0].InterfaceIndex)
}`, qiface, address, bits)
}

func windowsAddressRemoveScript(qiface, address string, bits int, index uint32) string {
	return fmt.Sprintf(`$alias = %s; $address = '%s'; $bits = %d; $index = %d;
$owned = @(Get-NetIPAddress -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq $index -and $_.IPAddress -eq $address });
if ($owned.Count -gt 0) {
    if ($owned.Count -ne 1 -or $owned[0].InterfaceAlias -ne $alias -or $owned[0].PrefixLength -ne $bits) { throw 'Address identity changed; refusing removal' };
    $owned[0] | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop;
    $remaining = @(Get-NetIPAddress -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq $index -and $_.IPAddress -eq $address });
    if ($remaining.Count -ne 0) { throw 'Address removal readback unconfirmed' }
}`, qiface, address, bits, index)
}

// A receipt is a bounded, canonical interface index and previous MTU. It
// is not a permanent object identity; native owners must retain the adapter.
func windowsMTUReceipt(raw string) (uint32, int, bool) {
	parts := strings.Split(raw, ":")
	if len(parts) != 3 || parts[0] != "MTU" {
		return 0, 0, false
	}
	index, ok := windowsCreatedRouteIndex("CREATED:" + parts[1])
	n, err := strconv.Atoi(parts[2])
	if !ok || err != nil || n <= 0 || strconv.Itoa(n) != parts[2] {
		return 0, 0, false
	}
	return index, n, true
}

// Get-NetIPInterface returns the MTU as NlMtu; only the Set-NetIPInterface
// parameter is called NlMtuBytes. Reading NlMtuBytes yields $null.
func windowsMTUReadScript(qiface, family string) string {
	return fmt.Sprintf(`$alias = %s; $family = '%s';
$state = @(Get-NetIPInterface -InterfaceAlias $alias -AddressFamily $family -PolicyStore ActiveStore -ErrorAction Stop);
if ($state.Count -ne 1 -or $state[0].InterfaceIndex -le 0 -or $state[0].NlMtu -le 0) { throw 'MTU baseline unconfirmed' };
Write-Output ('MTU:' + $state[0].InterfaceIndex + ':' + $state[0].NlMtu)`, qiface, family)
}

// Both application and compensation compare the expected value before
// changing it, and verify the resulting effective value afterwards. If a
// prior operation did not take effect, compensation is a verified no-op.
func windowsMTUChangeScript(qiface, family string, index uint32, expected, target int) string {
	return fmt.Sprintf(`$alias = %s; $family = '%s'; $index = %d; $expected = %d; $target = %d;
$state = @(Get-NetIPInterface -InterfaceIndex $index -AddressFamily $family -PolicyStore ActiveStore -ErrorAction Stop);
if ($state.Count -ne 1 -or $state[0].InterfaceAlias -ne $alias) { throw 'MTU interface identity changed' };
if ($state[0].NlMtu -ne $target) {
    if ($state[0].NlMtu -ne $expected) { throw 'MTU ownership changed' };
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily $family -NlMtuBytes $target -PolicyStore ActiveStore -ErrorAction Stop;
};
$state = @(Get-NetIPInterface -InterfaceIndex $index -AddressFamily $family -PolicyStore ActiveStore -ErrorAction Stop);
if ($state.Count -ne 1 -or $state[0].InterfaceAlias -ne $alias -or $state[0].NlMtu -ne $target) { throw 'MTU readback unconfirmed' };
Write-Output 'MTU-CONFIRMED'`, qiface, family, index, expected, target)
}
