// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package awgadapter

import (
	"testing"
	"time"

	"chimera.dev/pq"
)

func TestPQStorePrivateRoundTrip(t *testing.T) {
	old := pqStoreDir
	pqStoreDir = t.TempDir() + "/pq"
	defer func() { pqStoreDir = old }()
	logs := []string{}
	logf := func(level, format string, args ...any) { logs = append(logs, level) }
	var local, remote, base pq.Key
	local[0], remote[0], base[0] = 1, 2, 3
	s := openPQStore(logf)
	k := pq.NewKeyring(base)
	var next pq.Key
	next[0] = 9
	k.Advance(next, time.Now())
	s.save(local, remote, k)
	if got := openPQStore(logf).load(local, remote, base); got.Current != next || got.Renewals != 1 {
		t.Fatal("renewed key not restored", got.Renewals)
	}
	if len(logs) != 0 {
		t.Fatal("unexpected warnings", logs)
	}
}
