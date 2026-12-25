// SPDX-License-Identifier: Apache-2.0

//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"golang.org/x/sys/windows"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// NewWindowsInterfaceVerifier binds native network operations to the
// already-owned interface LUID and its observed index and alias. The caller
// must retain the adapter. Observation is not an atomic kernel lease.
func NewWindowsInterfaceVerifier(luid uint64, name string) (func() error, error) {
	return newWindowsInterfaceVerifier(luid, name, func(luid uint64) (windows.MibIfRow2, error) {
		row := windows.MibIfRow2{InterfaceLuid: luid}
		err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row)
		return row, err
	})
}

func newWindowsInterfaceVerifier(luid uint64, name string, read func(uint64) (windows.MibIfRow2, error)) (func() error, error) {
	invalid := errors.New("owned Windows interface identity unavailable or changed")
	if luid == 0 || name == "" || read == nil {
		return nil, invalid
	}
	match := func(row windows.MibIfRow2, err error) bool {
		return err == nil && row.InterfaceLuid == luid && row.InterfaceIndex != 0 && strings.EqualFold(windows.UTF16ToString(row.Alias[:]), name)
	}
	first, err := read(luid)
	if !match(first, err) {
		return nil, invalid
	}
	var mu sync.Mutex
	retired := false
	return func() error {
		mu.Lock()
		defer mu.Unlock()
		if retired {
			return invalid
		}
		row, err := read(luid)
		if !match(row, err) || row.InterfaceIndex != first.InterfaceIndex || row.InterfaceGuid != first.InterfaceGuid {
			retired = true
			return invalid
		}
		return nil
	}, nil
}

func (Configurator) ConfigureNetwork(plan c.NetworkPlan) (func() error, error) {
	return ConfigureNativeWindowsNetwork(context.Background(), plan)
}

// ConfigureNativeWindowsNetwork is the privileged executor for a previously
// authorised interface plan. A cancelled request stops admitting setup commands;
// rollback uses independent deadlines. No firewall/DNS or protection grant.
func ConfigureNativeWindowsNetwork(ctx context.Context, plan c.NetworkPlan) (func() error, error) {
	return configureNativeWindowsNetwork(ctx, plan, nil)
}

// ConfigureOwnedWindowsNetwork checks the owner-held native interface identity
// before every setup and rollback command. A changed alias is not permission
// to modify an unrelated replacement adapter.
func ConfigureOwnedWindowsNetwork(ctx context.Context, plan c.NetworkPlan, verify func() error) (func() error, error) {
	if verify == nil {
		return nil, fmt.Errorf("owned interface verifier required")
	}
	return configureNativeWindowsNetwork(ctx, plan, verify)
}

// Each command starts PowerShell and loads its networking module, which can
// take well over ten seconds the first time on a slow or busy machine.
const nativeCommandTimeout = 60 * time.Second

func configureNativeWindowsNetwork(ctx context.Context, plan c.NetworkPlan, verify func() error) (func() error, error) {
	if ctx == nil {
		return nil, fmt.Errorf("native network context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, fmt.Errorf("resolve native PowerShell: %w", err)
	}
	exe := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	runner := func(parent context.Context) WindowsRunner {
		return func(script string) (string, error) {
			ctx, cancel := context.WithTimeout(parent, nativeCommandTimeout)
			defer cancel()
			if err := ctx.Err(); err != nil {
				return "", err
			}
			cmd := exec.CommandContext(ctx, exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+script)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return string(out), fmt.Errorf("PowerShell network configuration: %w: %s", err, strings.TrimSpace(string(out)))
			}
			return strings.TrimSpace(string(out)), nil
		}
	}
	// The owned interface must remain allocated until cleanup completes.
	// Each compensation is bounded independently, even if the request times out.
	setup, undo := runner(ctx), runner(context.Background())
	if err := validate(plan); err != nil {
		return nil, err
	}
	// Capture the original interface index before the first mutation. The
	// existing owner verifier remains mandatory on the owned path.
	if verify != nil {
		if err := verify(); err != nil {
			return nil, err
		}
	}
	iface, err := net.InterfaceByName(plan.Interface)
	if err != nil || iface == nil || iface.Index <= 0 || uint64(iface.Index) > uint64(^uint32(0)) {
		return nil, errNetworkPlanReadback
	}
	index := uint32(iface.Index)
	check := func() error {
		if verify != nil {
			if err := verify(); err != nil {
				return err
			}
		}
		current, err := net.InterfaceByName(plan.Interface)
		if err != nil || current == nil || current.Index != int(index) {
			return errNetworkPlanReadback
		}
		return nil
	}
	// Match Linux's existing local-subnet preflight before writing any
	// addresses or routes. A conflicting local interface is not ours to
	// displace. Recheck the retained adapter around inventory observation.
	if err := check(); err != nil {
		return nil, err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, errors.New("local interface inventory unavailable")
	}
	if err := inspectLocalNetworkPreflight(plan, interfaces, func(i net.Interface) ([]net.Addr, error) { return i.Addrs() }); err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	setup, undo = guardWindowsNetworkRunners(check, setup, undo)
	cleanup, setupErr := configureWindowsNetworkAtIndex(plan, setup, undo, index)
	return confirmAppliedNetworkPlan(cleanup, setupErr, func() error {
		readCtx, cancel := context.WithTimeout(ctx, nativeAddressReadinessTimeout)
		defer cancel()
		// The readiness deadline also bounds each native readback subprocess.
		read, _ := guardWindowsNetworkRunners(check, runner(readCtx), undo)
		return confirmWindowsNetworkPlanContext(readCtx, plan, index, read)
	})
}
