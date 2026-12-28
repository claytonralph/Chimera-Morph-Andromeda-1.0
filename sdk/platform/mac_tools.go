// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

// MacRunner runs one of macOS's own network programs and returns its output.
type MacRunner func(stdin, path string, args ...string) (string, error)

// RunMacTool runs a program by its full path, so that nothing from PATH runs
// with administrator rights.
func RunMacTool(stdin, path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	b, err := cmd.CombinedOutput()
	out := string(b)
	if err == nil && path == macRoute {
		err = macRouteError(out)
	}
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", path, strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return out, nil
}

const (
	macRoute    = "/sbin/route"
	macIfconfig = "/sbin/ifconfig"
)

// macRouteError finds the failures that `route` reports in words only.
func macRouteError(out string) error {
	for _, bad := range []string{"File exists", "not in table", "writing to routing socket", "bad address", "Network is unreachable"} {
		if strings.Contains(out, bad) {
			return errors.New("the route was not changed")
		}
	}
	return nil
}

// MacVia is where a route leads: to a router, or straight out of an interface.
type MacVia struct {
	Router    netip.Addr
	Interface string
}

func (v MacVia) IsValid() bool { return v.Router.IsValid() || v.Interface != "" }

// MacRouteArgs is one `route` command line.
func MacRouteArgs(verb string, to netip.Prefix, via MacVia) []string {
	family := "-inet"
	if to.Addr().Is6() {
		family = "-inet6"
	}
	args := []string{"-n", verb, family}
	if to.IsSingleIP() {
		args = append(args, "-host", to.Addr().String())
	} else {
		args = append(args, "-net", to.Masked().String())
	}
	if via.Router.IsValid() {
		return append(args, via.Router.String())
	}
	return append(args, "-interface", via.Interface)
}

func macTunnelName(s string) bool {
	n, ok := strings.CutPrefix(s, "utun")
	return ok && n != "" && len(n) < 6 && strings.Trim(n, "0123456789") == ""
}

// configureMacNetwork gives the tunnel its addresses and the profile's own
// routes. macOS drops both together with the tunnel, so an unfinished cleanup
// leaves nothing behind.
func configureMacNetwork(plan c.NetworkPlan, run MacRunner) (func() error, error) {
	if err := validate(plan); err != nil {
		return nil, err
	}
	if !macTunnelName(plan.Interface) {
		return nil, errors.New("invalid macOS tunnel interface name")
	}
	var undo [][]string
	cleanup := func() error {
		var errs []error
		for i := len(undo) - 1; i >= 0; i-- {
			if _, err := run("", undo[i][0], undo[i][1:]...); err != nil {
				errs = append(errs, err)
			}
		}
		undo = nil
		return errors.Join(errs...)
	}
	fail := func(err error) (func() error, error) { return nil, errors.Join(err, cleanup()) }
	route := func(to netip.Prefix) error {
		via := MacVia{Interface: plan.Interface}
		if _, err := run("", macRoute, MacRouteArgs("add", to, via)...); err != nil {
			return err
		}
		undo = append(undo, append([]string{macRoute}, MacRouteArgs("delete", to, via)...))
		return nil
	}
	if plan.MTU > 0 {
		if _, err := run("", macIfconfig, plan.Interface, "mtu", fmt.Sprint(plan.MTU)); err != nil {
			return fail(err)
		}
	}
	for _, p := range plan.Addresses {
		addr := p.Addr().String()
		set, unset := []string{plan.Interface, "inet", p.String(), addr, "alias"}, []string{plan.Interface, "inet", addr, "-alias"}
		if p.Addr().Is6() {
			set, unset = []string{plan.Interface, "inet6", p.String(), "alias"}, []string{plan.Interface, "inet6", addr, "-alias"}
		}
		if _, err := run("", macIfconfig, set...); err != nil {
			return fail(err)
		}
		undo = append(undo, append([]string{macIfconfig}, unset...))
	}
	if _, err := run("", macIfconfig, plan.Interface, "up"); err != nil {
		return fail(err)
	}
	// An address on a tunnel does not bring a route to its network.
	done := map[netip.Prefix]bool{}
	for _, p := range plan.Addresses {
		if net := p.Masked(); p.Addr().Is4() && !p.IsSingleIP() && !done[net] {
			if err := route(net); err != nil {
				return fail(err)
			}
			done[net] = true
		}
	}
	for _, r := range plan.Routes {
		if r = r.Masked(); done[r] {
			continue
		}
		if err := route(r); err != nil {
			return fail(err)
		}
		done[r] = true
	}
	return cleanup, nil
}
