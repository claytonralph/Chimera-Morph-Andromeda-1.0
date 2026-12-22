// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestHandshakeStatusSeparatesActiveAndAuthenticated(t *testing.T) {
	now := time.Unix(1800000000, 0)
	raw := func(times ...int64) string {
		var b strings.Builder
		for _, ts := range times {
			fmt.Fprintf(&b, "public_key=redacted\nlast_handshake_time_sec=%d\nrx_bytes=5\ntx_bytes=7\n", ts)
		}
		return b.String()
	}
	for _, tc := range []struct {
		name      string
		started   time.Time
		expects   bool
		raw       string
		state     string
		connected bool
		peers     int
	}{
		{"pending", now.Add(-time.Second), true, raw(0), "awaiting_handshake", false, 0},
		{"mismatch_or_unreachable", now.Add(-20 * time.Second), true, raw(0), "no_handshake", false, 0},
		{"passive_server", now.Add(-time.Hour), false, raw(0), "awaiting_handshake", false, 0},
		{"fresh", now.Add(-time.Minute), true, raw(now.Unix() - 1), "authenticated", true, 1},
		{"partial", now.Add(-time.Minute), true, raw(0, now.Unix()-1), "partially_authenticated", true, 1},
		{"stale", now.Add(-time.Hour), true, raw(now.Unix() - 181), "handshake_stale", false, 0},
		{"future", now.Add(-time.Minute), true, raw(now.Unix() + 60), "no_handshake", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := applyHandshakeStatus(Status{Active: true}, tc.raw, tc.started, now, tc.expects)
			if !s.Active || s.Connected != tc.connected || s.ConnectionState != tc.state || s.RecentHandshakePeers != tc.peers {
				t.Fatalf("%+v", s)
			}
			if tc.state == "no_handshake" && !strings.Contains(s.StatusHint, "same AmneziaWG profile") {
				t.Fatal("missing troubleshooting hint")
			}
		})
	}
}

func TestReceiveRecoveryStateLabel(t *testing.T) {
	for _, tc := range []struct {
		state             uint32
		inbound, baseline uint64
		want              string
	}{
		{0, 0, 0, "ready"}, {rxRecovering, 9, 0, "recovering"}, {rxFailed, 9, 0, "exhausted"},
		{rxRebound, 9, 9, "rebound_unverified"}, {rxRebound, 8, 9, "rebound_unverified"},
		{rxRebound, 10, 9, "local_inbound_resumed"}, {99, 0, 0, "unknown"},
	} {
		if got := receiveRecoveryStateLabel(tc.state, tc.inbound, tc.baseline); got != tc.want {
			t.Errorf("state %d: %s != %s", tc.state, got, tc.want)
		}
	}
}
