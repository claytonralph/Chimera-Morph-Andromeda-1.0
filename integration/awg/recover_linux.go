// SPDX-License-Identifier: Apache-2.0

// Original Chimera integration glue. No upstream implementation copied.
//go:build !android

package awgadapter

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	ng "chimera.dev/netguard"
)

// BlockLeftBehind reports whether an earlier session's kill switch is still
// blocking the internet. Ask only while this process has no session.
func BlockLeftBehind() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", ng.Table).CombinedOutput()
	if err == nil {
		return true, nil
	}
	if strings.Contains(string(out), "No such file") || errors.Is(err, exec.ErrNotFound) {
		return false, nil
	}
	return false, fmt.Errorf("read kill switch state: %w", err)
}

// RecoverHost undoes what an interrupted full-tunnel session left on this
// computer: the original resolv.conf, the policy rules and routes of the
// full-tunnel table, and the kill switch, in that order. Run it only while
// Chimera is not connected; it removes the barrier that keeps traffic from
// leaking. Each step reports what it changed.
func RecoverHost(logf func(string, string, ...any)) error {
	var errs []error
	if restored, err := restoreStaticDNS(); err != nil {
		errs = append(errs, fmt.Errorf("restore DNS: %w", err))
	} else if restored {
		logf("INFO", "Restored the original resolv.conf")
	}
	table := strconv.Itoa(ng.DefaultRouteTable)
	for _, fam := range []string{"-4", "-6"} {
		out, err := recoverIP(fam, "rule", "show")
		if err != nil {
			// A host without that address family has nothing to undo.
			if !strings.Contains(err.Error(), "not supported") {
				errs = append(errs, err)
			}
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(out))
		for sc.Scan() {
			line := sc.Text()
			pref, rest, ok := strings.Cut(line, ":")
			// Chimera's own rules: all traffic into its table, and the
			// exceptions for each server address.
			transport := (strings.TrimSpace(pref) == strconv.Itoa(ng.DefaultTransportPriority) || strings.TrimSpace(pref) == strconv.Itoa(ng.DefaultUnreachablePriority)) && strings.Contains(rest, " to ")
			if !ok || !transport && !strings.Contains(rest, "lookup "+table) {
				continue
			}
			if _, err := recoverIP(fam, "rule", "del", "pref", strings.TrimSpace(pref)); err != nil {
				errs = append(errs, err)
			} else {
				logf("INFO", "Removed policy rule %s (%s)", strings.TrimSpace(pref), fam)
			}
		}
		if routes, err := recoverIP(fam, "route", "show", "table", table); err == nil && strings.TrimSpace(routes) != "" {
			if _, err := recoverIP(fam, "route", "flush", "table", table); err != nil {
				errs = append(errs, err)
			} else {
				logf("INFO", "Cleared full-tunnel routes (%s)", fam)
			}
		}
	}
	if len(errs) > 0 {
		errs = append(errs, errors.New("kill switch left in place because routing was not fully restored"))
		return errors.Join(errs...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "nft", "delete", "table", "inet", ng.Table).CombinedOutput(); err != nil {
		if !strings.Contains(string(out), "No such file") {
			return fmt.Errorf("remove kill switch: %v: %s", err, strings.TrimSpace(string(out)))
		}
	} else {
		logf("INFO", "Removed the kill switch (nftables table %s)", ng.Table)
	}
	return nil
}

func recoverIP(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
