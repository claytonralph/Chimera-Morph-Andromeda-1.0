// SPDX-License-Identifier: Apache-2.0

package pq

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Keyring holds the preshared keys one side of a tunnel can use. Base is
// the key in the profile; Current is the newest key both sides agreed;
// Previous is the key before it, kept in case the other side never
// installed Current.
type Keyring struct {
	Base, Current, Previous Key
	Renewals                uint64
	RenewedAt               time.Time
}

// NewKeyring starts a keyring at the profile key.
func NewKeyring(base Key) Keyring {
	return Keyring{Base: base, Current: base, Previous: base}
}

// Advance installs the key of a completed renewal.
func (k *Keyring) Advance(next Key, now time.Time) {
	if next == k.Current {
		return
	}
	k.Previous, k.Current = k.Current, next
	k.Renewals++
	k.RenewedAt = now
}

// Candidates lists the distinct keys to try, newest first, when a
// handshake does not complete with Current.
func (k Keyring) Candidates() []Key {
	out := []Key{k.Current}
	for _, c := range []Key{k.Previous, k.Base} {
		dup := false
		for _, o := range out {
			dup = dup || o == c
		}
		if !dup {
			out = append(out, c)
		}
	}
	return out
}

// Adopt records that a handshake completed with key x, so the other side
// holds x. It reports whether Current changed.
func (k *Keyring) Adopt(x Key) bool {
	if x == k.Current {
		return false
	}
	for _, c := range k.Candidates() {
		if c == x {
			k.Current = x
			return true
		}
	}
	return false
}

// Store keeps the keyrings of one device, one per tunnel (local and remote
// static key). Only a hash of the base key is stored: a new profile resets
// its keyring. The encoded store holds secret keys; keep it private.
type Store struct {
	entries map[string]storeEntry
}

type storeEntry struct {
	BaseHash  string    `json:"base_sha256"`
	Current   string    `json:"current"`
	Previous  string    `json:"previous"`
	Renewals  uint64    `json:"renewals"`
	RenewedAt time.Time `json:"renewed_at,omitzero"`
}

type storeFile struct {
	Version int                   `json:"version"`
	Tunnels map[string]storeEntry `json:"tunnels"`
}

// MaxStoreSize bounds an encoded store.
const MaxStoreSize = 1 << 20

func tunnelID(local, remote Key) string {
	return hex.EncodeToString(local[:]) + ":" + hex.EncodeToString(remote[:])
}

func baseHash(base Key) string {
	h := sha256.Sum256(append([]byte("Chimera PQ v1 base"), base[:]...))
	return hex.EncodeToString(h[:])
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{entries: map[string]storeEntry{}} }

// DecodeStore reads an encoded store. A damaged store is an error; the
// caller starts from an empty one, which falls back to the profile keys.
func DecodeStore(raw []byte) (*Store, error) {
	if len(raw) > MaxStoreSize {
		return nil, errors.New("post-quantum key store too large")
	}
	var f storeFile
	if err := json.Unmarshal(raw, &f); err != nil || f.Version != 1 {
		return nil, errors.New("post-quantum key store unreadable")
	}
	s := NewStore()
	for id, e := range f.Tunnels {
		if _, ok := decodeKey(e.Current); !ok {
			continue
		}
		if _, ok := decodeKey(e.Previous); !ok {
			continue
		}
		s.entries[id] = e
	}
	return s, nil
}

// Encode writes the store.
func (s *Store) Encode() ([]byte, error) {
	return json.Marshal(storeFile{Version: 1, Tunnels: s.entries})
}

func decodeKey(v string) (Key, bool) {
	var k Key
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(raw) != KeySize {
		return k, false
	}
	copy(k[:], raw)
	return k, true
}

// Load returns the keyring for a tunnel, or a fresh one at base when none
// is stored or the profile key changed.
func (s *Store) Load(local, remote, base Key) Keyring {
	e, ok := s.entries[tunnelID(local, remote)]
	if !ok || e.BaseHash != baseHash(base) {
		return NewKeyring(base)
	}
	cur, _ := decodeKey(e.Current)
	prev, _ := decodeKey(e.Previous)
	return Keyring{Base: base, Current: cur, Previous: prev, Renewals: e.Renewals, RenewedAt: e.RenewedAt}
}

// Save records a tunnel's keyring.
func (s *Store) Save(local, remote Key, k Keyring) {
	s.entries[tunnelID(local, remote)] = storeEntry{
		BaseHash:  baseHash(k.Base),
		Current:   base64.StdEncoding.EncodeToString(k.Current[:]),
		Previous:  base64.StdEncoding.EncodeToString(k.Previous[:]),
		Renewals:  k.Renewals,
		RenewedAt: k.RenewedAt,
	}
}

// Retain drops every tunnel whose local key is local but whose remote key
// is not in keep, so revoked devices leave no keys behind.
func (s *Store) Retain(local Key, keep []Key) {
	want := map[string]bool{}
	for _, r := range keep {
		want[tunnelID(local, r)] = true
	}
	prefix := hex.EncodeToString(local[:]) + ":"
	for id := range s.entries {
		if len(id) > len(prefix) && id[:len(prefix)] == prefix && !want[id] {
			delete(s.entries, id)
		}
	}
}
