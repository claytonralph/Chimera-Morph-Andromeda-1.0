// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// A running Chimera leaves its private page address in a file that only
// administrators can read, so that starting Chimera again shows the running
// one instead of starting a second.
type runningInstance struct {
	URL string `json:"url"`
}

func (a *appServer) runningPath() string {
	p := a.serverStorePath()
	if p == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(p), "running.json")
}

// findRunning returns the page address of a Chimera that answers, or "".
func (a *appServer) findRunning() string {
	raw, err := readPrivateStoreFile(a.runningPath(), 4096)
	if err != nil {
		return ""
	}
	var r runningInstance
	if json.Unmarshal(raw, &r) != nil {
		return ""
	}
	u, err := url.Parse(r.URL)
	// Only ever talk to this computer.
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Fragment == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	origin := "http://" + u.Host
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/settings", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+u.Fragment)
	req.Header.Set("Origin", origin)
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return ""
	}
	return r.URL
}

// announceRunning writes the file; the returned function removes it again.
func (a *appServer) announceRunning(address string) func() {
	path := a.runningPath()
	if path == "" {
		return func() {}
	}
	raw, err := json.Marshal(runningInstance{URL: address})
	if err != nil {
		return func() {}
	}
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil || checkServerStoreDirectory(path) != nil {
		return func() {}
	}
	_ = os.Remove(path)
	if err := writeAdminFile(path, raw); err != nil {
		if a.logs != nil {
			a.logs.Add("WARN", "Starting Chimera again will not find this one: "+err.Error())
		}
		return func() {}
	}
	return func() {
		if now, err := readPrivateStoreFile(path, 4096); err == nil && string(now) == string(raw) {
			_ = os.Remove(path)
		}
	}
}

var startRetry = 5 * time.Second // tests shorten it

// autoConnecting is what the app does without the user: connecting at start,
// and trying again. OFF ends all of it.
type autoConnecting struct {
	sync.Mutex
	stops map[*context.CancelFunc]bool
}

func (t *autoConnecting) begin(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	t.Lock()
	defer t.Unlock()
	if t.stops == nil {
		t.stops = map[*context.CancelFunc]bool{}
	}
	t.stops[&cancel] = true
	return ctx, func() {
		cancel()
		t.Lock()
		defer t.Unlock()
		delete(t.stops, &cancel)
	}
}

func (t *autoConnecting) stop() {
	t.Lock()
	defer t.Unlock()
	for cancel := range t.stops {
		(*cancel)()
	}
}

// connectAtStart turns the VPN on with the server that was used last. The
// network may still be coming up right after the computer started.
func (a *appServer) connectAtStart(ctx context.Context) {
	if !a.loadSettings().AutoConnect {
		return
	}
	saved, ok, err := readServerStore(a.serverStorePath())
	if err != nil || !ok || saved.Selected < 0 {
		a.logs.Add("WARN", "Connect at start is on, but no server is selected")
		return
	}
	config := saved.Profiles[saved.Selected].Config
	ctx, done := a.auto.begin(ctx)
	defer done()
	for try := 1; try <= 40; try++ {
		if a.manager.Status().Active || !a.loadSettings().AutoConnect {
			return
		}
		result := a.startConnection(ctx, connectionRequest{Config: config, Interface: a.defaultIface})
		if result.code == 0 {
			a.logs.Add("INFO", "Connected at start")
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(startRetry):
		}
	}
	a.logs.Add("ERROR", "Connect at start gave up; press ON to try again")
}
