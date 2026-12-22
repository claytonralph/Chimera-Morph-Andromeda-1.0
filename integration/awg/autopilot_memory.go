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

// autopilotNetworkKeys hashes the current network's identity with the server
// key, so the same café gives a different key for a different server and the
// file reveals neither. The first key includes the gateway's hardware
// address; the second, without it, is the fallback when the kill switch has
// already let that neighbour entry expire.
func autopilotNetworkKeys(serverKey string) []string {
	gw, mac := currentNetworkIdentity()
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

// networkMemory binds the memory to the network seen when the session
// started (before the kill switch hides it).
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
