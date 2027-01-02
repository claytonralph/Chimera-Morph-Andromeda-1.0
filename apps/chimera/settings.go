// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

// appSettings are choices the user makes once and keeps. The file holds
// nothing secret, but it stays private to the user like the saved servers.
type appSettings struct {
	// Hiding of traffic patterns: off, light or strong.
	Hiding string `json:"hiding"`
	// AutoConnect turns the VPN on when Chimera starts.
	AutoConnect bool `json:"auto_connect"`
	// Backup lets Chimera move to another saved server when the chosen one
	// stops answering.
	Backup bool `json:"backup"`
	// BlockAds asks the server to block ads and trackers for this device.
	BlockAds bool `json:"block_ads"`
	// SecondServer is the saved server that the selected one leads to; empty:
	// one server only.
	SecondServer string `json:"second_server"`
}

const settingsMaxBytes = 4096

func (s appSettings) valid() bool {
	return len(s.SecondServer) <= 320 && (s.Hiding == "off" || s.Hiding == "light" || s.Hiding == "strong")
}

func (a *appServer) settingsPath() string {
	p := a.serverStorePath()
	if p == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(p), "settings.json")
}

// loadSettings falls back to the defaults for anything missing or damaged: a
// broken settings file must never keep the app from starting.
func (a *appServer) loadSettings() appSettings {
	s := appSettings{Hiding: "off"}
	raw, err := readPrivateStoreFile(a.settingsPath(), settingsMaxBytes)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && a.logs != nil {
			a.logs.Add("WARN", "Settings could not be read; using the defaults")
		}
		return s
	}
	read := s
	if json.Unmarshal(raw, &read) != nil || !read.valid() {
		return s
	}
	return read
}

func (a *appServer) saveSettings(s appSettings) error {
	path := a.settingsPath()
	if path == "" {
		return errors.New("no settings folder on this system")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := checkServerStoreDirectory(path); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(raw, '\n'))
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return moveIntoPlace(tmp.Name(), path)
}

// settingsView is what the page sees: the stored choices, and whether Chimera
// starts with the computer, which the system itself knows.
type settingsView struct {
	appSettings
	Autostart bool `json:"autostart"`
}

func (a *appServer) autostart() (on func() bool, set func(bool) error) {
	on, set = a.autostartState, a.autostartSet
	if on == nil {
		on = autostartOn
	}
	if set == nil {
		set = setAutostart
	}
	return on, set
}

// settings reads or changes them. A change names only what it changes, and is
// applied to a running connection at once.
func (a *appServer) settings(w http.ResponseWriter, r *http.Request) {
	a.settingsMu.Lock()
	defer a.settingsMu.Unlock()
	on, set := a.autostart()
	view := settingsView{appSettings: a.loadSettings(), Autostart: on()}
	was := view
	if r.Method == http.MethodGet {
		writeJSON(w, view)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, settingsMaxBytes))
	if err != nil || !json.Valid(raw) || json.Unmarshal(raw, &view) != nil || !view.valid() {
		http.Error(w, "invalid settings", http.StatusBadRequest)
		return
	}
	if view.Autostart != was.Autostart {
		if err := set(view.Autostart); err != nil {
			http.Error(w, localDisplayMessage(err.Error()), http.StatusConflict)
			return
		}
	}
	if view.appSettings != was.appSettings {
		if err := a.saveSettings(view.appSettings); err != nil {
			http.Error(w, "settings could not be saved", http.StatusInternalServerError)
			return
		}
	}
	if view.Hiding != was.Hiding || view.BlockAds != was.BlockAds {
		a.applySettings(view.appSettings)
	}
	writeJSON(w, view)
}

func (a *appServer) applySettings(s appSettings) {
	a.blockAds.Store(s.BlockAds)
	a.blocking.changed()
	if a.setHiding == nil {
		return
	}
	if err := a.setHiding(s.Hiding); err != nil && a.logs != nil {
		a.logs.Add("ERROR", "Hiding of traffic patterns: "+err.Error())
	}
}
