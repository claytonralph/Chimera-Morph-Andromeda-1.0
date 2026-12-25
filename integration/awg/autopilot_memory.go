// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"chimera.dev/controller/autopilot"
)

// autopilotMemory remembers, per network, what Chimera Intelligence learned
// there (transport outcomes, connection lifetimes, round-trip baselines).
// Networks are stored only as salted hashes; nothing in the file names a
// network, an address or a server.
type autopilotMemory struct {
	mu   sync.Mutex
	path string
}

type autopilotMemoryEntry struct {
	Model   json.RawMessage `json:"model"`
	Updated int64           `json:"updated"`
}

const autopilotMemoryEntryMax = 8 << 10

const autopilotMemoryMax = 256

func newAutopilotMemory() *autopilotMemory {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return nil
	}
	return &autopilotMemory{path: filepath.Join(dir, "Chimera", "autopilot-memory.json")}
}

func (m *autopilotMemory) load() map[string]autopilotMemoryEntry {
	out := map[string]autopilotMemoryEntry{}
	f, err := os.Open(m.path)
	if err != nil {
		return out
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 || !autopilotMemoryPrivate(st.Mode(), runtime.GOOS) {
		return out
	}
	_ = json.NewDecoder(f).Decode(&out)
	return out
}

// autopilotMemoryPrivate rejects a memory file others could have written. On
// Windows Go reports every file as 0666 whatever its ACL, so the mode says
// nothing there: the file lives in the user's own profile (%AppData%), which
// only that user and administrators can write.
func autopilotMemoryPrivate(mode fs.FileMode, goos string) bool {
	return goos == "windows" || mode.Perm()&0o077 == 0
}

func (m *autopilotMemory) Recall(network string) ([]byte, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.load()[network]
	return e.Model, ok && len(e.Model) != 0
}

func (m *autopilotMemory) Remember(network string, model []byte) {
	if m == nil || len(model) == 0 || len(model) > autopilotMemoryEntryMax || !json.Valid(model) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	all := m.load()
	all[network] = autopilotMemoryEntry{Model: append(json.RawMessage(nil), model...), Updated: time.Now().Unix()}
	if len(all) > autopilotMemoryMax {
		keys := make([]string, 0, len(all))
		for k := range all {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return all[keys[i]].Updated < all[keys[j]].Updated })
		for _, k := range keys[:len(all)-autopilotMemoryMax] {
			delete(all, k)
		}
	}
	data, err := json.Marshal(all)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".autopilot-memory-*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Chmod(tmp.Name(), 0o600) != nil || os.Rename(tmp.Name(), m.path) != nil {
		_ = os.Remove(tmp.Name())
	}
}

// networkKeys hashes a network's identity with the server key, so the same
// café gives a different key for a different server and the file reveals
// neither. The first key includes the gateway's hardware address; the second,
// without it, is the fallback when the kill switch has already let that
// neighbour entry expire.
func networkKeys(serverKey, gw, mac string) []string {
	if gw == "" {
		return nil
	}
	key := func(id string) string {
		sum := sha256.Sum256([]byte("chimera-autopilot-network-v1|" + serverKey + "|" + id))
		return hex.EncodeToString(sum[:16])
	}
	keys := []string{}
	if mac != "" {
		keys = append(keys, key(gw+"|"+mac))
	}
	return append(keys, key(gw+"|"))
}

// networkWatch tells when the device has joined another network.
type networkWatch struct {
	serverKey string
	gw, mac   string // the network in use
	newGW     string // a different one, seen once
	newMAC    string
}

// watchNetwork starts from the network the device is on now.
func watchNetwork(serverKey string) networkWatch {
	w := networkWatch{serverKey: serverKey}
	w.gw, w.mac = currentNetworkIdentity()
	return w
}

func (w *networkWatch) keys() []string { return networkKeys(w.serverKey, w.gw, w.mac) }

// elsewhere reports whether this is not the network in use.
func (w *networkWatch) elsewhere(gw, mac string) bool {
	return gw != "" && w.gw != "" && (gw != w.gw || mac != "" && w.mac != "" && mac != w.mac)
}

// moved reports, from one look, that the device is on another network.
// Together with a connection that just went silent one look is enough.
func (w *networkWatch) moved(gw, mac string) []string {
	if !w.elsewhere(gw, mac) {
		return nil
	}
	w.gw, w.mac, w.newGW, w.newMAC = gw, mac, "", ""
	return w.keys()
}

// look takes the identity seen now and returns the memory keys of a network
// the device has moved to, or nil. A move counts once it has been seen twice in
// a row. Two networks often share a gateway address such as 192.168.1.1; they
// are told apart by its hardware address when both are known.
func (w *networkWatch) look(gw, mac string) []string {
	if gw == "" {
		return nil // no network at the moment
	}
	if w.gw == "" {
		w.gw, w.mac = gw, mac
		return w.keys()
	}
	if !w.elsewhere(gw, mac) {
		if w.mac == "" {
			w.mac = mac
		}
		w.newGW, w.newMAC = "", ""
		return nil
	}
	if gw != w.newGW || mac != w.newMAC {
		w.newGW, w.newMAC = gw, mac
		return nil
	}
	w.gw, w.mac, w.newGW, w.newMAC = gw, mac, "", ""
	return w.keys()
}

// boundMemory is the memory for one network, and its name for the brain.
func boundMemory(m *autopilotMemory, keys []string) (autopilot.Memory, string) {
	if m == nil || len(keys) == 0 {
		return nil, ""
	}
	return networkMemory{m: m, keys: keys}, keys[0]
}

// networkMemory binds the memory to one network.
type networkMemory struct {
	m    *autopilotMemory
	keys []string
}

func (n networkMemory) Recall(string) ([]byte, bool) {
	for _, k := range n.keys {
		if r, ok := n.m.Recall(k); ok {
			return r, true
		}
	}
	return nil, false
}

func (n networkMemory) Remember(_ string, model []byte) {
	for _, k := range n.keys {
		n.m.Remember(k, model)
	}
}
