// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"testing"
	"time"
)

func TestParsePeerHandshakesPerPeer(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	raw := "private_key=00\n" +
		"public_key=aa\nlast_handshake_time_sec=1799999990\nlast_handshake_time_nsec=500\n" +
		"public_key=bb\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n" +
		"public_key=cc\nlast_handshake_time_sec=1800000100\n" + // future
		"public_key=dd\nlast_handshake_time_sec=1799999000\nlast_handshake_time_sec=1799999999\n" // duplicate key: first wins
	got, err := parsePeerHandshakes(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Time{time.Unix(1799999990, 500), time.Unix(1799999000, 0)}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if !got[i].Equal(want[i]) {
			t.Fatalf("peer %d: got %v, want %v", i, got[i], want[i])
		}
	}
}

func TestParsePeerHandshakesIgnoresOrphansAndMalformed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	raw := "last_handshake_time_sec=1799999990\n" + // before any peer
		"public_key=aa\nlast_handshake_time_sec=abc\n" +
		"public_key=bb\nlast_handshake_time_sec=1799999990\nlast_handshake_time_nsec=2000000000\n" // invalid nsec ignored
	got, err := parsePeerHandshakes(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Equal(time.Unix(1799999990, 0)) {
		t.Fatalf("got %v", got)
	}
}

func TestContractBackendHandshakesRequireCurrentGeneration(t *testing.T) {
	b := NewContractBackend(NewManager(nil), "", "")
	if _, err := b.PeerHandshakes(t.Context(), 1); err == nil {
		t.Fatal("inactive backend returned handshake evidence")
	}
}
