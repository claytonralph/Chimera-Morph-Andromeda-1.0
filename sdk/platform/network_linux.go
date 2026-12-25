// SPDX-License-Identifier: Apache-2.0

//go:build linux

package platform

import (
	"context"
	"errors"
	"fmt"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"os"
	"strings"
)

type LinuxIPRunner func(...string) (string, error)

func (Configurator) ConfigureNetwork(plan c.NetworkPlan) (func() error, error) {
	identity, err := observeLinuxInterface(plan.Interface)
	if err != nil {
		return nil, err
	}
	return configureLinuxOwnedNetwork(plan, identity, observeLinuxInterface)
}

func configureLinuxOwnedNetwork(plan c.NetworkPlan, identity linuxInterfaceIdentity, observe func(string) (linuxInterfaceIdentity, error)) (func() error, error) {
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf("root privileges are required to configure the TUN interface")
	}
	if err := validate(plan); err != nil {
		return nil, err
	}
	if !gatewayInterfaceName(plan.Interface) || plan.Interface == "lo" || plan.Interface != identity.name {
		return nil, errors.New("invalid owned Linux tunnel interface name")
	}
	runner, err := newTrustedLinuxIPRunner()
	if err != nil {
		return nil, err
	}
	guarded, err := guardLinuxInterfaceFrom(identity, observe, runner)
	if err != nil {
		return nil, err
	}
	if err := preflightLinuxNetwork(plan, guarded); err != nil {
		return nil, err
	}
	read := func() (linuxOwnedSettings, error) {
		before, err := observe(identity.name)
		if err != nil || before != identity {
			return linuxOwnedSettings{}, errLinuxInterfaceIdentity
		}
		state, err := readLinuxOwnedSettings(identity)
		if err != nil {
			return linuxOwnedSettings{}, err
		}
		after, err := observe(identity.name)
		if err != nil || after != identity {
			return linuxOwnedSettings{}, errLinuxInterfaceIdentity
		}
		return state, nil
	}
	baseline, err := read()
	if err != nil {
		return nil, err
	}
	checked := guardLinuxOwnedSettings(plan.Interface, baseline, read, guarded)
	cleanup, setupErr := configureLinuxNetwork(plan, guardLinuxRouteCompensations(plan.Interface, checked), baseline.mtu, baseline.up)
	return confirmAppliedNetworkPlan(cleanup, setupErr, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), nativeAddressReadinessTimeout)
		defer cancel()
		return confirmReadyLinuxNetworkPlan(ctx, plan, identity.index, read, guarded)
	})
}

// A real native invocation supplies its observed initial MTU and administrative
// link state. The injectable legacy entry point has no baseline observation.
func configureLinuxNetwork(plan c.NetworkPlan, run LinuxIPRunner, initialMTU int, initiallyUp bool) (func() error, error) {
	if err := validate(plan); err != nil {
		return nil, err
	}
	if run == nil {
		return nil, fmt.Errorf("native runner unavailable")
	}
	iface := plan.Interface
	if !gatewayInterfaceName(iface) || iface == "lo" {
		return nil, errors.New("invalid owned Linux tunnel interface name")
	}
	var undo [][]string
	cleanup := func() error {
		var failures []error
		for i := len(undo) - 1; i >= 0; i-- {
			// A failed compensation is not proof of absence. The native
			// runner exposes no independently verified absence receipt.
			// Preserve every error; continue the remaining compensations.
			if _, err := run(undo[i]...); err != nil {
				failures = append(failures, err)
			}
		}
		return errors.Join(failures...)
	}
	fail := func(err error) (func() error, error) {
		return nil, SetupFailure(err, cleanup())
	}
	apply := func(args, inverse []string) error {
		if _, err := run(args...); err != nil {
			// A failed mutating command may have changed native state before
			// reporting failure. Do not claim that rollback is confirmed or
			// guess ownership of the failed operation's resource.
			return SetupFailure(err, errors.New("native network operation outcome unconfirmed"))
		}
		if inverse != nil {
			undo = append(undo, inverse)
		}
		return nil
	}
	if initialMTU != plan.MTU {
		var inverse []string
		if initialMTU > 0 {
			inverse = []string{"link", "set", "dev", iface, "mtu", fmt.Sprint(initialMTU)}
		}
		if err := apply([]string{"link", "set", "dev", iface, "mtu", fmt.Sprint(plan.MTU)}, inverse); err != nil {
			return fail(err)
		}
	}
	for _, addr := range plan.Addresses {
		if err := apply([]string{"address", "add", addr.String(), "dev", iface},
			[]string{"address", "del", addr.String(), "dev", iface}); err != nil {
			return fail(err)
		}
	}
	if !initiallyUp {
		if err := apply([]string{"link", "set", "dev", iface, "up"},
			[]string{"link", "set", "dev", iface, "down"}); err != nil {
			return fail(err)
		}
	}
	if len(plan.Routes) > 0 {
		seen := map[string]bool{}
		for _, prefix := range plan.Routes {
			key := prefix.Masked().String()
			if seen[key] {
				continue
			}
			seen[key] = true
			family := "-4"
			if prefix.Addr().Is6() {
				family = "-6"
			}
			existing, err := run(family, "route", "show", "exact", key)
			if err != nil {
				return fail(err)
			}
			if strings.TrimSpace(existing) != "" {
				// Never replace another interface's route. Reject mixed
				// ownership as well, rather than accepting one matching line.
				if !linuxExistingRouteMatches(existing, prefix.Masked(), iface) {
					return fail(fmt.Errorf("route conflict or ambiguous ownership for %s", key))
				}
				continue
			}
			if err := apply([]string{family, "route", "add", key, "dev", iface},
				[]string{family, "route", "del", key, "dev", iface}); err != nil {
				return fail(err)
			}
		}
	}
	return onceCleanup(cleanup), nil
}
