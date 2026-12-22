// SPDX-License-Identifier: Apache-2.0

// Original Chimera integration glue. No upstream implementation copied.
package awgadapter

import (
	"sync"

	"chimera.dev/pq"
)

// pqStore keeps renewed preshared keys across restarts. A missing or
// damaged store starts from the profile keys, which the other side can
// always fall back to.
type pqStore struct {
	mu    sync.Mutex
	path  string
	store *pq.Store
	logf  func(string, string, ...any)
}

func openPQStore(logf func(string, string, ...any)) *pqStore {
	s := &pqStore{path: pqStorePath(), store: pq.NewStore(), logf: logf}
	if s.path == "" {
		return s
	}
	raw, err := readPQStore(s.path)
	if err != nil || raw == nil {
		return s
	}
	defer clear(raw)
	if st, err := pq.DecodeStore(raw); err == nil {
		s.store = st
	} else {
		logf("WARN", "Post-quantum key store unreadable; starting from the profile keys")
	}
	return s
}

func (s *pqStore) load(local, remote, base pq.Key) pq.Keyring {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store.Load(local, remote, base)
}

func (s *pqStore) save(local, remote pq.Key, k pq.Keyring) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.Save(local, remote, k)
	s.writeLocked()
}

func (s *pqStore) retain(local pq.Key, keep []pq.Key) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.Retain(local, keep)
	s.writeLocked()
}

func (s *pqStore) writeLocked() {
	if s.path == "" {
		return
	}
	raw, err := s.store.Encode()
	if err == nil {
		err = writePQStore(s.path, raw)
		clear(raw)
	}
	if err != nil {
		s.logf("WARN", "Post-quantum key store not saved; a restart falls back to an earlier key: %v", err)
	}
}
