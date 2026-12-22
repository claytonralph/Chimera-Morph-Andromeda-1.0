// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"sync"
	"time"
)

type LogStore struct {
	mu      sync.Mutex
	entries []string
	max     int
	oldest  int
}

func NewLogStore(max int) *LogStore {
	if max < 100 {
		max = 500
	}
	return &LogStore{max: max}
}

func (s *LogStore) Add(level, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := fmt.Sprintf("%s [%s] %s", time.Now().Format("15:04:05"), localLogLevel(level), localDisplayMessage(message))
	if len(s.entries) < s.max {
		s.entries = append(s.entries, line)
		return
	}
	if s.max == 0 {
		return
	}
	s.entries[s.oldest] = line
	s.oldest++
	if s.oldest == s.max {
		s.oldest = 0
	}
}

func (s *LogStore) Snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return nil
	}
	out := make([]string, len(s.entries))
	n := copy(out, s.entries[s.oldest:])
	copy(out[n:], s.entries[:s.oldest])
	return out
}
