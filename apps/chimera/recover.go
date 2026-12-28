// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"

	"chimera.dev/awgadapter"
)

// noChimeraTunnel refuses recovery while any Chimera tunnel adapter exists,
// including one owned by another process.
func noChimeraTunnel() error {
	if ifaces, err := net.Interfaces(); err == nil {
		for _, i := range ifaces {
			if strings.HasPrefix(strings.ToLower(i.Name), "chimera") {
				return fmt.Errorf("a Chimera tunnel (%s) is still up; press OFF or close Chimera first", i.Name)
			}
		}
	}
	return awgadapter.OtherSession()
}

// refreshBlockedLocked re-reads whether an earlier session's kill switch is
// still in place. It runs at start and after lifecycle changes, not on every
// status read.
func (a *appServer) refreshBlockedLocked() {
	if a.blockLeftBehind == nil {
		return
	}
	if a.manager != nil && a.manager.Status().Active {
		a.blockedByEarlier = false // the block, if any, is this session's own
		return
	}
	if a.blockHeld {
		a.blockedByEarlier = false // kept on purpose, between two servers
		return
	}
	left, err := a.blockLeftBehind()
	if err != nil {
		if a.logs != nil {
			a.logs.Add("WARN", "Could not check for a kill switch left by an earlier session: "+err.Error())
		}
		return
	}
	if left && !a.blockedByEarlier && a.logs != nil {
		a.logs.Add("WARN", "Chimera stopped unexpectedly earlier; its kill switch is still blocking the internet")
	}
	a.blockedByEarlier = left
}

// restore is the app's own `recover`: it removes a kill switch that an earlier
// session left behind, only on the user's request and never under a session.
func (a *appServer) restore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.restoreInternet().write(w)
}

func (a *appServer) restoreInternet() lifecycleResponse {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	switch {
	case a.closing:
		return lifecycleError(http.StatusConflict, "shutdown in progress")
	case a.restoreHost == nil:
		return lifecycleError(http.StatusServiceUnavailable, "restore is unavailable")
	case a.manager.Status().Active || a.directWatchStop != nil || a.blockHeld:
		return lifecycleError(http.StatusConflict, "Chimera is on; press OFF first")
	case a.directCleanupFailed:
		return lifecycleError(http.StatusConflict, "the last session did not close cleanly; restart Chimera, then restore")
	}
	if err := a.restoreHost(); err != nil {
		if a.logs != nil {
			a.logs.Add("ERROR", "Restore internet: "+err.Error())
		}
		a.refreshBlockedLocked()
		return lifecycleError(http.StatusInternalServerError, err.Error())
	}
	a.refreshBlockedLocked()
	return lifecycleResponse{status: a.statusLocked()}
}

// runRecover puts the computer's networking back after an interrupted
// full-tunnel session: original DNS, routes, and no kill switch. It refuses
// while a Chimera tunnel exists, because removing the kill switch under a
// live session would let traffic leave outside the tunnel.
func runRecover(args []string, out io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: chimera recover")
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		return errors.New("run as root: sudo ./chimera recover")
	}
	if runtime.GOOS == "windows" && !isElevated() {
		return errors.New("run from an administrator terminal: chimera.exe recover")
	}
	if err := noChimeraTunnel(); err != nil {
		return err
	}
	err := awgadapter.RecoverHost(func(level, format string, a ...any) { fmt.Fprintf(out, format+"\n", a...) })
	if err == nil {
		fmt.Fprintln(out, "Networking restored.")
	}
	return err
}
