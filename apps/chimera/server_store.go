// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

// The server store makes the desktop a one-button app: the named servers the
// user adds are kept for this user account, so after a restart the last
// selected server is ready and ON connects immediately.
//
// The collection holds private keys. On Windows it is sealed with DPAPI for
// the current user before it touches the disk; on other systems it is an
// owner-only file (0600 in a 0700 directory) read back only when it is still a
// private regular file. Contents are never logged. The password-protected
// .chimera-servers export remains the way to move servers between machines.

const (
	serverStoreMagic      = "CHIMSV01"
	serverStoreMaxServers = 20
	serverStoreMaxConfig  = 1 << 20
	serverStoreMaxBytes   = 24 << 20
	serverStoreMaxName    = 80
)

var errServerStore = errors.New("saved servers rejected")

type storedServer struct {
	Name   string `json:"name"`
	Config string `json:"config"`
}

type serverCollection struct {
	Version  int            `json:"version"`
	Profiles []storedServer `json:"profiles"`
	Selected int            `json:"selected"`
}

func defaultServerStorePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "Chimera", "servers.dat")
}

func (a *appServer) serverStorePath() string {
	if a.serverStorePathOverride != "" {
		return a.serverStorePathOverride
	}
	return defaultServerStorePath()
}

// validate applies the same rules as the page and the encrypted export, so a
// stored collection can always be exported and an export can always be stored.
func (c serverCollection) validate() error {
	if c.Version != 1 || c.Profiles == nil || len(c.Profiles) > serverStoreMaxServers || c.Selected < -1 || c.Selected >= len(c.Profiles) {
		return errServerStore
	}
	if len(c.Profiles) == 0 && c.Selected != -1 {
		return errServerStore
	}
	names := make(map[string]struct{}, len(c.Profiles))
	for _, p := range c.Profiles {
		n := p.Name
		if n == "" || n != strings.TrimSpace(n) || utf8.RuneCountInString(n) > serverStoreMaxName || !utf8.ValidString(n) || hasControl(n) {
			return errServerStore
		}
		key := strings.ToLower(n)
		if _, dup := names[key]; dup {
			return errServerStore
		}
		names[key] = struct{}{}
		if p.Config == "" || p.Config != strings.TrimSpace(p.Config) || len(p.Config) > serverStoreMaxConfig || !utf8.ValidString(p.Config) {
			return errServerStore
		}
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func emptyServerCollection() serverCollection {
	return serverCollection{Version: 1, Profiles: []storedServer{}, Selected: -1}
}

// Reject a linked or publicly accessible store directory rather than trust
// its existing permissions. This does not claim whole-path or multi-process locking.
func checkServerStoreDirectory(path string) error {
	info, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return errServerStore
	}
	return nil
}

// decodeStoreObject requires an exact and complete schema rather than
// silently accepting repeated, case-folded or absent field names.
func decodeStoreObject(raw []byte, targets map[string]any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return errServerStore
	}
	seen := make(map[string]bool, len(targets))
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		target, allowed := targets[key]
		if err != nil || !ok || !allowed || seen[key] {
			return errServerStore
		}
		seen[key] = true
		var field json.RawMessage
		err = d.Decode(&field)
		if err == nil && bytes.Equal(bytes.TrimSpace(field), []byte("null")) {
			err = errServerStore
		}
		if err == nil {
			err = json.Unmarshal(field, target)
		}
		wipe(field)
		if err != nil {
			return errServerStore
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || len(seen) != len(targets) {
		return errServerStore
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errServerStore
	}
	return nil
}

// The decoding type applies the same exact schema to every nested record.
// Keep the regular storedServer type unchanged for encoding and application use.
type decodedStoredServer storedServer

func (p *decodedStoredServer) UnmarshalJSON(raw []byte) error {
	return decodeStoreObject(raw, map[string]any{"name": &p.Name, "config": &p.Config})
}

func decodeServerCollection(raw []byte) (serverCollection, error) {
	if len(raw) > serverStoreMaxBytes || !utf8.Valid(raw) {
		return emptyServerCollection(), errServerStore
	}
	var c serverCollection
	var profiles []decodedStoredServer
	if err := decodeStoreObject(raw, map[string]any{"version": &c.Version, "profiles": &profiles, "selected": &c.Selected}); err != nil || profiles == nil || len(profiles) > serverStoreMaxServers {
		return emptyServerCollection(), errServerStore
	}
	c.Profiles = make([]storedServer, 0, len(profiles))
	for _, p := range profiles {
		c.Profiles = append(c.Profiles, storedServer(p))
	}
	if c.validate() != nil {
		return emptyServerCollection(), errServerStore
	}
	return c, nil
}

func readServerStore(path string) (serverCollection, bool, error) {
	if path == "" {
		return emptyServerCollection(), false, nil
	}
	if err := checkServerStoreDirectory(path); errors.Is(err, fs.ErrNotExist) {
		return emptyServerCollection(), false, nil
	} else if err != nil {
		return emptyServerCollection(), false, errServerStore
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return emptyServerCollection(), false, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return emptyServerCollection(), false, errServerStore
	}
	raw, err := readPrivateStoreFile(path, serverStoreMaxBytes)
	defer wipe(raw)
	if errors.Is(err, fs.ErrNotExist) {
		return emptyServerCollection(), false, nil
	}
	if err != nil || len(raw) <= len(serverStoreMagic) || string(raw[:len(serverStoreMagic)]) != serverStoreMagic {
		return emptyServerCollection(), false, errServerStore
	}
	clear, err := unprotectServerStore(raw[len(serverStoreMagic):])
	if err != nil {
		return emptyServerCollection(), false, errServerStore
	}
	defer wipe(clear)
	c, err := decodeServerCollection(clear)
	if err != nil {
		return emptyServerCollection(), false, errServerStore
	}
	return c, true, nil
}

func writeServerStore(path string, c serverCollection) error {
	if path == "" || c.validate() != nil {
		return errServerStore
	}
	// Never silently replace a store that cannot be read safely.
	if _, _, err := readServerStore(path); err != nil {
		return errServerStore
	}
	if len(c.Profiles) == 0 {
		return removeServerStore(path)
	}
	clear, err := json.Marshal(c)
	if err != nil {
		return errServerStore
	}
	defer wipe(clear)
	sealed, err := protectServerStore(clear)
	if err != nil {
		return err
	}
	defer wipe(sealed)
	out := append([]byte(serverStoreMagic), sealed...)
	defer wipe(out)
	if len(out) > serverStoreMaxBytes {
		return errServerStore
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkServerStoreDirectory(path); err != nil {
		return errServerStore
	}
	tmp, err := os.CreateTemp(dir, ".servers-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return moveIntoPlace(name, path)
}

func removeServerStore(path string) error {
	if path == "" {
		return nil
	}
	if err := checkServerStoreDirectory(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return errServerStore
	}
	// An explicitly forgotten corrupt private file may be removed, but a
	// directory or link is never a server store.
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return errServerStore
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

type serverStoreResponse struct {
	Stored   bool           `json:"stored"`
	Profiles []storedServer `json:"profiles"`
	Selected int            `json:"selected"`
}

// servers serves GET (load), PUT (replace) and DELETE (forget all) for the
// local, token-authorised desktop page only.
func (a *appServer) servers(w http.ResponseWriter, r *http.Request) {
	path := a.serverStorePath()
	a.serverStoreMu.Lock()
	defer a.serverStoreMu.Unlock()
	switch r.Method {
	case http.MethodGet:
		c, ok, err := readServerStore(path)
		if err != nil {
			http.Error(w, "saved servers unavailable", http.StatusConflict)
			return
		}
		writeJSON(w, serverStoreResponse{Stored: ok, Profiles: c.Profiles, Selected: c.Selected})
	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, serverStoreMaxBytes)
		defer r.Body.Close()
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		defer wipe(raw)
		c, err := decodeServerCollection(raw)
		if err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if err := writeServerStore(path, c); err != nil {
			if errors.Is(err, errServerStore) {
				http.Error(w, "servers could not be saved", http.StatusBadRequest)
			} else {
				http.Error(w, "servers could not be saved", http.StatusInternalServerError)
			}
			return
		}
		writeJSON(w, serverStoreResponse{Stored: len(c.Profiles) > 0, Profiles: []storedServer{}, Selected: c.Selected})
	case http.MethodDelete:
		if err := removeServerStore(path); err != nil {
			http.Error(w, "saved servers could not be removed", http.StatusInternalServerError)
			return
		}
		writeJSON(w, serverStoreResponse{Profiles: []storedServer{}, Selected: -1})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
