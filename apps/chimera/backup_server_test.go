// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"chimera.dev/configengine/profile"
	"chimera.dev/contracts"
)

func TestOutageNeedsPatienceAndANetwork(t *testing.T) {
	good := contracts.Status{Active: true, Connected: true, Internet: "ok", Autopilot: &contracts.AutopilotStatus{Healthy: true}}
	silent := good
	silent.Autopilot = &contracts.AutopilotStatus{}
	noInternet := good
	noInternet.Internet = "blocked"
	type step struct {
		s       contracts.Status
		network bool
		seconds int
	}
	for name, c := range map[string]struct {
		steps []step
		want  string
	}{
		"works":                         {[]step{{good, true, 300}}, ""},
		"silent for a moment":           {[]step{{good, true, 60}, {silent, true, 20}, {good, true, 4}, {silent, true, 20}}, ""},
		"silent":                        {[]step{{good, true, 60}, {silent, true, 40}}, "does not answer"},
		"never answered":                {[]step{{contracts.Status{Active: true}, true, 40}}, "does not answer"},
		"no network":                    {[]step{{good, true, 60}, {silent, false, 600}}, ""},
		"the network is just back":      {[]step{{silent, false, 600}, {silent, true, 20}}, ""},
		"lost its internet":             {[]step{{good, true, 60}, {noInternet, true, 40}}, "has lost its internet connection"},
		"never passed anything on":      {[]step{{noInternet, true, 600}}, ""},
		"no session but still blocking": {[]step{{contracts.Status{}, true, 40}}, "does not answer"},
	} {
		now := time.Unix(1000, 0)
		o := outage{patience: backupPatience, last: now}
		got := ""
		for _, st := range c.steps {
			for range st.seconds / 2 {
				now = now.Add(backupLook)
				if reason, _ := o.look(now, st.s, st.network); reason != "" && got == "" {
					got = reason
				}
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// The computer slept: the first looks after that prove nothing.
	o := outage{patience: backupPatience, last: time.Unix(1000, 0), since: time.Unix(990, 0)}
	if reason, _ := o.look(time.Unix(9000, 0), silent, true); reason != "" {
		t.Error("moved right after sleep")
	}
}

func TestPatienceGrowsWhenNothingAnswers(t *testing.T) {
	var got []time.Duration
	for moves := range 12 {
		got = append(got, patienceAfter(moves, 2))
	}
	if got[0] != backupPatience || got[1] != backupPatience || got[2] != 2*backupPatience || got[11] != backupPatienceMax || !slices.IsSorted(got) {
		t.Fatal(got)
	}
}

func backupProfile(t *testing.T, server, endpoint, routes string) string {
	t.Helper()
	mine, err := profile.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.203.71.2/24\nDNS = 10.203.71.1\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s", mine.PrivateKey, server, endpoint, routes)
}

func backupKey(t *testing.T) string {
	t.Helper()
	k, err := profile.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey
}

func TestBackupForTakesOnlyEqualProtection(t *testing.T) {
	const all = "0.0.0.0/0"
	homeKey := backupKey(t)
	home := storedServer{"Home", backupProfile(t, homeKey, "192.0.2.1:51820", all)}
	good := storedServer{"Good", backupProfile(t, backupKey(t), "192.0.2.2:51820", all)}
	saved := []storedServer{
		{"Same server", backupProfile(t, homeKey, "192.0.2.1:4500", all)},
		{"Split", backupProfile(t, backupKey(t), "192.0.2.3:51820", "10.0.0.0/8")},
		good, home,
		{"Named", backupProfile(t, backupKey(t), "vpn.example.com:51820", all)},
		{"Broken", "nonsense"},
		{"Six", backupProfile(t, backupKey(t), "[2001:db8::1]:51820", all)},
	}
	servers, skipped := backupFor(connectionRequest{Config: home.Config}, saved)
	var names []string
	for _, s := range servers {
		names = append(names, s.Name)
	}
	if !slices.Equal(names, []string{"Home", "Good", "Six"}) {
		t.Errorf("servers %v", names)
	}
	if text := strings.Join(skipped, "|"); len(skipped) != 3 || !strings.Contains(text, "Split") || !strings.Contains(text, "Named") || !strings.Contains(text, "Broken") {
		t.Errorf("skipped %v", skipped)
	}
	servers, _ = backupFor(connectionRequest{Config: home.Config + "\n"}, []storedServer{good})
	if len(servers) != 2 || servers[0].Name != backupUnnamed {
		t.Errorf("a server that is not saved: %v", servers)
	}
}

// backupHost plays a computer with a kill switch and some servers.
type backupHost struct {
	mu      sync.Mutex
	app     *appServer
	dead    map[string]bool // configs of servers that do not answer
	broken  map[string]bool // configs that cannot even be started
	config  string
	done    chan struct{}
	keep    bool
	blocked bool
	opened  int // times the internet was open while the VPN should be on
	started []string
	restore int
}

func (h *backupHost) Connect(config, _ string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.started = append(h.started, config)
	if h.broken[config] {
		return errors.New("no route")
	}
	h.config, h.done, h.blocked = config, make(chan struct{}), true
	return nil
}

func (h *backupHost) ConnectContext(_ context.Context, config, iface string) error {
	return h.Connect(config, iface)
}

func (h *backupHost) Disconnect() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.config != "" {
		h.config = ""
		close(h.done)
		if !h.keep {
			h.blocked = false
			h.opened++
		}
	}
	return nil
}

func (h *backupHost) Status() contracts.Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.config == "" {
		return contracts.Status{ConnectionState: "disconnected"}
	}
	s := contracts.Status{Active: true, FullTunnel: true, KillSwitch: true, RuntimeEvidenceAvailable: true, ConnectionState: "no_handshake", Carrier: contracts.CarrierStatus{Running: true}}
	if !h.dead[h.config] {
		s.Connected, s.ConnectionState = true, "authenticated"
	}
	return s
}

func newBackupHost(t *testing.T, on bool, saved ...storedServer) *backupHost {
	t.Helper()
	h := &backupHost{dead: map[string]bool{}, broken: map[string]bool{}}
	h.app = &appServer{manager: h, logs: NewLogStore(500), serverStorePathOverride: filepath.Join(t.TempDir(), "private", "servers.dat"),
		backendDone: func() <-chan struct{} { h.mu.Lock(); defer h.mu.Unlock(); return h.done },
		keepBlocked: func(v bool) { h.mu.Lock(); defer h.mu.Unlock(); h.keep = v },
		restoreHost: func() error { h.mu.Lock(); defer h.mu.Unlock(); h.blocked = false; h.restore++; return nil }}
	if err := writeServerStore(h.app.serverStorePath(), serverCollection{Version: 1, Profiles: saved, Selected: 0}); err != nil {
		t.Fatal(err)
	}
	if err := h.app.saveSettings(appSettings{Hiding: "off", Backup: on}); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *backupHost) now() (config string, blocked bool, opened int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.config, h.blocked, h.opened
}

func (h *backupHost) set(m map[string]bool, config string, v bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m[config] = v
}

func (h *backupHost) status(t *testing.T) applicationStatus {
	t.Helper()
	synctest.Wait()
	w := httptest.NewRecorder()
	h.app.status(w, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var s applicationStatus
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	return s
}

func TestBackupServerTakesOverBehindTheKillSwitch(t *testing.T) {
	home := storedServer{"Home", backupProfile(t, backupKey(t), "192.0.2.1:51820", "0.0.0.0/0")}
	spare := storedServer{"Spare", backupProfile(t, backupKey(t), "192.0.2.2:51820", "0.0.0.0/0")}
	synctest.Test(t, func(t *testing.T) {
		h := newBackupHost(t, true, home, spare)
		if r := h.app.startConnection(t.Context(), connectionRequest{Config: home.Config}); r.code != 0 {
			t.Fatal(r.message)
		}
		time.Sleep(10 * time.Minute)
		if c, _, _ := h.now(); c != home.Config || h.status(t).Backup != nil {
			t.Fatal("left a server that works")
		}
		h.set(h.dead, home.Config, true)
		time.Sleep(backupPatience - 10*time.Second)
		if c, _, _ := h.now(); c != home.Config {
			t.Fatal("moved too early")
		}
		time.Sleep(20 * time.Second)
		c, blocked, opened := h.now()
		if c != spare.Config || !blocked || opened != 0 {
			t.Fatalf("on the spare %t, blocked %t, opened %d times", c == spare.Config, blocked, opened)
		}
		if b := h.status(t).Backup; b == nil || b.Server != "Spare" || b.InsteadOf != "Home" || b.Switching {
			t.Fatalf("%+v", b)
		}
		// It stays there, also when the first server is back, until that one is
		// needed again.
		h.set(h.dead, home.Config, false)
		time.Sleep(time.Hour)
		if c, _, _ := h.now(); c != spare.Config {
			t.Fatal("moved back without a reason")
		}
		h.set(h.dead, spare.Config, true)
		time.Sleep(time.Minute)
		if c, _, opened := h.now(); c != home.Config || opened != 0 || h.status(t).Backup != nil {
			t.Fatal("did not return")
		}
		if r := h.app.stopConnection(); r.code != 0 {
			t.Fatal(r.message)
		}
		time.Sleep(time.Hour)
		if c, blocked, _ := h.now(); c != "" || blocked || h.keep || len(h.started) != 3 || h.app.blockHeld {
			t.Fatal("OFF left something behind", blocked, h.keep, len(h.started))
		}
	})
}

func TestBackupServerIsTheUsersChoice(t *testing.T) {
	home := storedServer{"Home", backupProfile(t, backupKey(t), "192.0.2.1:51820", "0.0.0.0/0")}
	spare := storedServer{"Spare", backupProfile(t, backupKey(t), "192.0.2.2:51820", "0.0.0.0/0")}
	synctest.Test(t, func(t *testing.T) {
		h := newBackupHost(t, false, home, spare)
		h.set(h.dead, home.Config, true)
		h.app.startConnection(t.Context(), connectionRequest{Config: home.Config})
		time.Sleep(time.Hour)
		if len(h.started) != 1 {
			t.Fatal("moved although it is switched off")
		}
		if err := h.app.saveSettings(appSettings{Hiding: "off", Backup: true}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		if c, _, _ := h.now(); c != spare.Config {
			t.Fatal("switching it on has no effect on a running connection")
		}
		h.app.stopConnection()
	})
}

func TestNoServerCanBeStarted(t *testing.T) {
	home := storedServer{"Home", backupProfile(t, backupKey(t), "192.0.2.1:51820", "0.0.0.0/0")}
	spare := storedServer{"Spare", backupProfile(t, backupKey(t), "192.0.2.2:51820", "0.0.0.0/0")}
	synctest.Test(t, func(t *testing.T) {
		h := newBackupHost(t, true, home, spare)
		h.app.startConnection(t.Context(), connectionRequest{Config: home.Config})
		h.set(h.dead, home.Config, true)
		h.set(h.broken, home.Config, true)
		h.set(h.broken, spare.Config, true)
		time.Sleep(2 * time.Minute)
		s := h.status(t)
		if _, blocked, opened := h.now(); !blocked || opened != 0 || len(h.started) < 3 {
			t.Fatalf("blocked %t, opened %d, tries %d", blocked, opened, len(h.started))
		}
		if !s.Active || s.Connected || s.ConnectionState != "switching_server" || s.BlockedByEarlierSession {
			t.Fatalf("the page cannot offer OFF: %+v", s.Status)
		}
		if r := h.app.startConnection(t.Context(), connectionRequest{Config: home.Config}); r.code != http.StatusConflict {
			t.Fatal("a second session was admitted", r.code)
		}
		h.set(h.broken, spare.Config, false)
		time.Sleep(20 * time.Minute)
		if c, _, opened := h.now(); c != spare.Config || opened != 0 {
			t.Fatal("did not go on trying")
		}
		// OFF, and quitting, end a block without a session as well.
		for _, quit := range []bool{false, true} {
			h.set(h.broken, spare.Config, true)
			h.set(h.dead, spare.Config, true)
			time.Sleep(10 * time.Minute)
			if _, blocked, _ := h.now(); !blocked {
				t.Fatal("not blocked between the tries")
			}
			before := h.restore
			if quit {
				if ok, err := h.app.beginShutdown(); !ok || err != nil {
					t.Fatal(ok, err)
				}
			} else if r := h.app.stopConnection(); r.code != 0 || r.status.Active {
				t.Fatal(r.message)
			}
			if _, blocked, _ := h.now(); blocked || h.restore != before+1 {
				t.Fatal("the internet stays blocked after OFF")
			}
			if !quit {
				h.set(h.broken, home.Config, false)
				h.app.startConnection(t.Context(), connectionRequest{Config: home.Config})
				h.set(h.broken, home.Config, true)
			}
		}
	})
}
