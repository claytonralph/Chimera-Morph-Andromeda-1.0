// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
	"chimera.dev/configengine/profile"
	"chimera.dev/contracts"
)

// Backup servers: when the server in use stops answering, Chimera moves to
// another one of the user's saved servers. Autopilot looks for other ways to
// the same server first; this is for a server that is down or blocked
// altogether. The kill switch stays in place during the move.

const (
	backupLook = 2 * time.Second
	// How long nothing may work before moving on. A new connection gets longer:
	// Autopilot may have to try several ways to the server first.
	backupPatienceStart = 45 * time.Second
	backupPatience      = 30 * time.Second
	backupPatienceMax   = 5 * time.Minute
	backupUnnamed       = "your server"
)

// backupView is what the page shows while a backup is on.
type backupView struct {
	Server    string `json:"server"`
	InsteadOf string `json:"instead_of,omitempty"`
	Switching bool   `json:"switching"`
}

// outage decides from one look after another whether to leave the server.
type outage struct {
	patience    time.Duration
	last        time.Time
	since       time.Time // nothing has worked from then on
	hadInternet bool      // this server did pass traffic on
}

// look reports why the server should be left, or nothing. healthy says that
// the server works at this moment.
func (o *outage) look(now time.Time, s contracts.Status, network bool) (reason string, healthy bool) {
	gap := now.Sub(o.last)
	o.last = now
	if s.Internet == "ok" {
		o.hadInternet = true
	}
	switch {
	case !s.Active || !s.Connected || s.Autopilot != nil && !s.Autopilot.Healthy:
		reason = "does not answer"
	case s.Internet == "blocked" && o.hadInternet:
		// A server that never passed anything on is set up wrongly, or
		// meant to be like that. The app says so instead.
		reason = "has lost its internet connection"
	}
	// Without a network, or right after the computer slept, no server can
	// answer.
	if reason == "" || !network || gap > 5*backupLook {
		o.since = time.Time{}
		return "", reason == ""
	}
	if o.since.IsZero() {
		o.since = now
	}
	if now.Sub(o.since) < o.patience {
		return "", false
	}
	return reason, false
}

// patienceAfter grows while server after server does not answer. Then the
// network is the likelier culprit, and staying gives Autopilot time.
func patienceAfter(moves, servers int) time.Duration {
	p := backupPatience
	for rounds := moves / servers; rounds > 0 && p < backupPatienceMax; rounds-- {
		p *= 2
	}
	return min(p, backupPatienceMax)
}

// backupFor returns the servers to go through, the chosen one first, and why
// others were left out. A backup must protect as much as the chosen server
// does, and must be reachable while names cannot be looked up.
func backupFor(req connectionRequest, saved []storedServer) (servers []storedServer, skipped []string) {
	home := storedServer{Name: backupUnnamed, Config: strings.TrimSpace(req.Config)}
	cfg, err := profilecompat.ParseConfig(home.Config)
	if err != nil {
		return nil, nil
	}
	for _, p := range saved {
		if p.Config == home.Config {
			home.Name = p.Name
		}
	}
	servers = []storedServer{home}
	known := map[string]bool{serverIdentity(cfg): true}
	for _, p := range saved {
		if p.Config == home.Config {
			continue
		}
		other, err := profilecompat.ParseConfig(p.Config)
		ask := req
		ask.Config = p.Config
		switch id := serverIdentity(other); {
		case err != nil || unmetProtectionRequest(ask) != "":
			skipped = append(skipped, p.Name+" (its profile cannot be used here)")
		case cfg.RequestsFullTunnel() && !other.RequestsFullTunnel():
			skipped = append(skipped, p.Name+" (it does not protect all traffic)")
		case !fixedAddresses(other):
			skipped = append(skipped, p.Name+" (its profile names the server instead of giving its address)")
		case known[id]:
			// Another profile for the same server is no backup.
		default:
			known[id] = true
			servers = append(servers, p)
		}
	}
	return servers, skipped
}

func serverIdentity(c profile.Config) string {
	var keys []string
	for _, p := range c.Peers {
		keys = append(keys, strings.ToLower(p.PublicKey))
	}
	return strings.Join(keys, " ")
}

func fixedAddresses(c profile.Config) bool {
	for _, p := range c.Peers {
		host, _, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			return false
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return false
		}
	}
	return len(c.Peers) > 0
}

// watchServer starts looking after a new connection. Called with the lifecycle
// lock held.
func (a *appServer) watchServer(req connectionRequest) {
	a.stopWatchingServer()
	if a.keepBlocked == nil || req.RecordEndurance {
		return // a recording is about one server
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.backupMu.Lock()
	a.backupCancel, a.backupState = cancel, nil
	a.backupMu.Unlock()
	go a.runBackup(ctx, req)
}

// stopWatchingServer is part of every OFF. A move that is under way notices at
// its next step.
func (a *appServer) stopWatchingServer() {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	if a.backupCancel != nil {
		a.backupCancel()
	}
	a.backupCancel, a.backupState = nil, nil
}

func (a *appServer) backupNow() *backupView {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	if a.backupState == nil {
		return nil
	}
	v := *a.backupState
	return &v
}

// showBackup ignores a watcher that has been stopped meanwhile.
func (a *appServer) showBackup(ctx context.Context, v *backupView) {
	a.backupMu.Lock()
	defer a.backupMu.Unlock()
	if ctx.Err() == nil {
		a.backupState = v
	}
}

func (a *appServer) runBackup(ctx context.Context, req connectionRequest) {
	tick := time.NewTicker(backupLook)
	defer tick.Stop()
	o := outage{patience: backupPatienceStart, last: time.Now()}
	current, moves, told := strings.TrimSpace(req.Config), 0, ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		a.lifecycleMu.Lock()
		if ctx.Err() != nil || a.closing || a.directCleanupFailed {
			a.lifecycleMu.Unlock()
			return
		}
		held := a.blockHeld
		a.lifecycleMu.Unlock()
		// Not under the lock: the page asks for the status all the time, and
		// would find the application busy.
		s := a.manager.Status()
		if !s.Active && !held {
			a.showBackup(ctx, nil)
			return // the session ended for another reason, which has been reported
		}
		reason, healthy := o.look(time.Now(), s, a.networkPresent == nil || a.networkPresent())
		if healthy {
			moves, o.patience = 0, backupPatience
		}
		// Two servers in a row are never exchanged for one.
		if reason == "" || s.SecondServer != "" || !a.loadSettings().Backup {
			continue
		}
		servers, skipped := backupFor(req, a.savedServers())
		if note := strings.Join(skipped, ", "); note != told {
			told = note
			if note != "" {
				a.logs.Add("WARN", "Not used as a backup: "+note)
			}
		}
		if len(servers) < 2 {
			continue
		}
		at := 0
		for i, p := range servers {
			if p.Config == current {
				at = i
			}
		}
		from, to := servers[at], servers[(at+1)%len(servers)]
		a.logs.Add("WARN", from.Name+" "+reason+". Moving to "+to.Name+"; the internet stays blocked until it is connected.")
		view := backupView{Server: to.Name, Switching: true}
		if to.Config != servers[0].Config {
			view.InsteadOf = servers[0].Name
		}
		a.showBackup(ctx, &view)
		next := req
		next.Config = to.Config
		moves++
		if message := a.moveToServer(ctx, next); message != "" {
			a.logs.Add("ERROR", to.Name+" could not be used: "+message)
		}
		current = to.Config
		view.Switching = false
		if view.InsteadOf == "" {
			a.showBackup(ctx, nil)
		} else {
			a.showBackup(ctx, &view)
		}
		o = outage{patience: patienceAfter(moves, len(servers)), last: time.Now()}
	}
}

func (a *appServer) savedServers() []storedServer {
	a.serverStoreMu.Lock()
	defer a.serverStoreMu.Unlock()
	saved, _, err := readServerStore(a.serverStorePath())
	if err != nil {
		return nil
	}
	return saved.Profiles
}

// moveToServer ends this session and starts one with another server behind the
// same kill switch. If that fails, the internet stays blocked and the next look
// goes on from there; OFF removes the block.
func (a *appServer) moveToServer(ctx context.Context, req connectionRequest) string {
	a.lifecycleMu.Lock()
	defer a.lifecycleMu.Unlock()
	if ctx.Err() != nil || a.closing {
		return ""
	}
	a.keepBlocked(true)
	defer a.keepBlocked(false)
	a.blockHeld = a.blockHeld || a.manager.Status().FullTunnel
	if err := a.disconnectManaged(); err != nil {
		return err.Error()
	}
	result := a.connectLocked(ctx, req)
	if result.code != 0 {
		return result.message
	}
	a.blockHeld = false
	return ""
}

// releaseHeldBlock removes the kill switch that a move left without a session.
// Called with the lifecycle lock held, after the backend has disconnected.
func (a *appServer) releaseHeldBlock() error {
	if !a.blockHeld {
		return nil
	}
	if a.restoreHost != nil {
		if err := a.restoreHost(); err != nil {
			return err
		}
	}
	a.blockHeld = false
	a.refreshBlockedLocked()
	return nil
}

// movingStatus answers a status request during a move, which holds the
// lifecycle lock for some seconds.
func (a *appServer) movingStatus() (applicationStatus, bool) {
	v := a.backupNow()
	if v == nil || !v.Switching {
		return applicationStatus{}, false
	}
	out := describeApplicationStatus(contracts.Status{Active: true, ConnectionState: "switching_server"}, false, false)
	out.Backup = v
	return out, true
}

func (a *appServer) writeMovingStatus(w http.ResponseWriter) bool {
	s, ok := a.movingStatus()
	if ok {
		writeJSON(w, s)
	}
	return ok
}
