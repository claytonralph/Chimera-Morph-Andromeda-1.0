// SPDX-License-Identifier: Apache-2.0

package coreruntime

import (
	"context"
	"errors"
	mrand "math/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
)

type fakePeers struct {
	caps contracts.Capability
	puts []contracts.PeerSpec
	fail error
}

func (b *fakePeers) Capabilities() contracts.Capabilities {
	return contracts.Capabilities{Supported: b.caps}
}
func (b *fakePeers) Start(context.Context, contracts.Generation, contracts.Capability) error {
	return nil
}
func (b *fakePeers) Stop(context.Context, contracts.Generation) error { return nil }
func (b *fakePeers) Close(context.Context) error                      { return nil }
func (b *fakePeers) Health(context.Context, contracts.Generation) (contracts.Health, error) {
	return contracts.Health{}, nil
}
func (b *fakePeers) PutPeer(_ context.Context, _ contracts.Generation, s contracts.PeerSpec) error {
	if b.fail != nil {
		return b.fail
	}
	b.puts = append(b.puts, s)
	return nil
}
func (b *fakePeers) RemovePeer(context.Context, contracts.Generation, contracts.PeerID) error {
	return nil
}

type clock struct{ handshake time.Time }

func (c *clock) source(context.Context, contracts.Generation) (time.Time, error) {
	return c.handshake, nil
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func policy(mode MobilityMode, interval time.Duration, pool ...string) MobilityPolicy {
	p := MobilityPolicy{Peer: "server", Allowed: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")}, Home: ap(pool[0]),
		Mode: mode, Interval: interval, Entropy: mrand.New(mrand.NewSource(7))}
	for _, s := range pool {
		p.Candidates = append(p.Candidates, ap(s))
	}
	return p
}

func TestPortHopMovesConfirmsAndKeepsPeerRoutes(t *testing.T) {
	b := &fakePeers{caps: contracts.CapabilityPeers}
	ck := &clock{}
	now := time.Unix(1_800_000_000, 0)
	ck.handshake = now
	m, err := NewMobilityController(b, 1, policy(MobilityPortHop, time.Minute, "198.51.100.1:443", "198.51.100.1:8443", "198.51.100.1:51820"), ck.source, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Tick(context.Background(), now); err != nil || len(b.puts) != 0 {
		t.Fatal("hopped before the jittered first interval")
	}
	now = now.Add(2 * time.Minute)
	ck.handshake = now.Add(-time.Second)
	if err := m.Tick(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if len(b.puts) != 1 {
		t.Fatalf("puts = %d", len(b.puts))
	}
	got := b.puts[0]
	if got.Endpoint.Addr() != ap("198.51.100.1:443").Addr() || got.Endpoint.Port() == 443 || got.ID != "server" || len(got.Allowed) != 1 {
		t.Fatalf("bad port hop %+v", got)
	}
	if m.Status().State != devicepolicy.MobilityProbing {
		t.Fatal("move not pending confirmation")
	}
	ck.handshake = now.Add(time.Second)
	if err := m.Tick(context.Background(), now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); s.State != devicepolicy.MobilityConfirmed || s.Confirmed != 1 || s.Current != got.Endpoint {
		t.Fatalf("status %+v", s)
	}
}

func TestPortHopRollsBackWithoutAuthenticatedHandshake(t *testing.T) {
	b := &fakePeers{caps: contracts.CapabilityPeers}
	now := time.Unix(1_800_000_000, 0)
	ck := &clock{handshake: now}
	m, err := NewMobilityController(b, 1, policy(MobilityPortHop, 30*time.Second, "198.51.100.1:443", "198.51.100.1:8443"), ck.source, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Tick(context.Background(), now)
	now = now.Add(time.Minute)
	ck.handshake = now.Add(-time.Second)
	if err := m.Tick(context.Background(), now); err != nil || len(b.puts) != 1 {
		t.Fatal("no hop")
	}
	_ = m.Tick(context.Background(), now.Add(5*time.Second))
	if len(b.puts) != 1 {
		t.Fatal("rolled back early")
	}
	if err := m.Tick(context.Background(), now.Add(16*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(b.puts) != 2 || b.puts[1].Endpoint != ap("198.51.100.1:443") {
		t.Fatalf("rollback missing: %+v", b.puts)
	}
	if s := m.Status(); s.Rollbacks != 1 || s.Current != ap("198.51.100.1:443") || s.LastResult != devicepolicy.MobilityFailed {
		t.Fatalf("status %+v", s)
	}
}

func TestIPHopSelectsOnlyDistinctConfiguredIP(t *testing.T) {
	b := &fakePeers{caps: contracts.CapabilityPeers}
	now := time.Unix(1_800_000_000, 0)
	ck := &clock{handshake: now}
	m, err := NewMobilityController(b, 1, policy(MobilityIPHop, time.Minute, "198.51.100.1:443", "198.51.100.1:444", "203.0.113.5:443"), ck.source, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Tick(context.Background(), now)
	now = now.Add(2 * time.Minute)
	ck.handshake = now
	if err := m.Tick(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if len(b.puts) != 1 || b.puts[0].Endpoint != ap("203.0.113.5:443") {
		t.Fatalf("ip hop %+v", b.puts)
	}
}

func TestFailoverAfterStaleHandshakesAndNoRollbackToDeadPath(t *testing.T) {
	b := &fakePeers{caps: contracts.CapabilityPeers}
	now := time.Unix(1_800_000_000, 0)
	ck := &clock{handshake: now.Add(-10 * time.Minute)}
	m, err := NewMobilityController(b, 1, policy(MobilityFailover, 0, "198.51.100.1:443", "203.0.113.5:443"), ck.source, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		_ = m.Tick(context.Background(), now.Add(time.Duration(i)*time.Second))
	}
	if len(b.puts) != 0 {
		t.Fatal("failover before retry threshold")
	}
	now = now.Add(time.Minute)
	if err := m.Tick(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if len(b.puts) != 1 || b.puts[0].Endpoint != ap("203.0.113.5:443") {
		t.Fatalf("failover %+v", b.puts)
	}
	if err := m.Tick(context.Background(), now.Add(20*time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(b.puts) != 1 {
		t.Fatal("failover rolled back to the failing endpoint")
	}
}

func TestVerifiedIPFailover(t *testing.T) {
	b := &fakePeers{caps: contracts.CapabilityPeers}
	now := time.Unix(1_800_000_000, 0)
	ck := &clock{handshake: now.Add(-10 * time.Minute)}
	m, err := NewMobilityController(b, 1, policy(MobilityVerifiedIPFailover, 0, "198.51.100.1:443", "203.0.113.5:443"), ck.source, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = m.Tick(context.Background(), now.Add(time.Duration(i)*time.Second))
	}
	_ = m.Tick(context.Background(), now.Add(time.Minute))
	if len(b.puts) != 1 || b.puts[0].Endpoint.Addr() != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("verified ip failover %+v", b.puts)
	}
}

func TestMobilityAdmission(t *testing.T) {
	ok := &fakePeers{caps: contracts.CapabilityPeers}
	ck := &clock{}
	if _, err := NewMobilityController(&fakePeers{}, 1, policy(MobilityPortHop, time.Minute, "198.51.100.1:443", "198.51.100.1:444"), ck.source, nil); !errors.Is(err, contracts.ErrUnsupported) {
		t.Fatalf("backend without CapabilityPeers: %v", err)
	}
	cases := map[string]MobilityPolicy{
		"port hop without alternate port": policy(MobilityPortHop, time.Minute, "198.51.100.1:443", "203.0.113.5:443"),
		"ip hop without alternate ip":     policy(MobilityIPHop, time.Minute, "198.51.100.1:443", "198.51.100.1:444"),
		"interval too short":              policy(MobilityPortHop, time.Second, "198.51.100.1:443", "198.51.100.1:444"),
		"failover single candidate":       policy(MobilityFailover, 0, "198.51.100.1:443"),
		"failover with interval":          policy(MobilityFailover, time.Minute, "198.51.100.1:443", "203.0.113.5:443"),
		"verified ip same address":        policy(MobilityVerifiedIPFailover, 0, "198.51.100.1:443", "198.51.100.1:444"),
	}
	for name, p := range cases {
		if _, err := NewMobilityController(ok, 1, p, ck.source, nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	missingHome := policy(MobilityFailover, 0, "198.51.100.1:443", "203.0.113.5:443")
	missingHome.Home = ap("192.0.2.1:1")
	if _, err := NewMobilityController(ok, 1, missingHome, ck.source, nil); err == nil {
		t.Fatal("home outside pool accepted")
	}
}

func TestActuationFailureIsReportedAndRetried(t *testing.T) {
	b := &fakePeers{caps: contracts.CapabilityPeers, fail: errors.New("backend busy")}
	now := time.Unix(1_800_000_000, 0)
	ck := &clock{handshake: now}
	var logs int
	m, err := NewMobilityController(b, 1, policy(MobilityPortHop, 30*time.Second, "198.51.100.1:443", "198.51.100.1:444"), ck.source, func(string, ...any) { logs++ })
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Tick(context.Background(), now)
	now = now.Add(time.Minute)
	ck.handshake = now
	if err := m.Tick(context.Background(), now); err == nil {
		t.Fatal("failure hidden")
	}
	if s := m.Status(); s.Failures != 1 || s.Current != ap("198.51.100.1:443") || logs != 1 {
		t.Fatalf("status %+v logs %d", s, logs)
	}
}

func TestMoveConfirmedByAuthenticatedReceiveWithoutHandshake(t *testing.T) {
	b := &fakePeers{caps: contracts.CapabilityPeers}
	now := time.Unix(1_800_000_000, 0)
	ck := &clock{handshake: now}
	var rx uint64 = 1000
	m, err := NewMobilityController(b, 1, policy(MobilityIPHop, time.Minute, "198.51.100.1:443", "203.0.113.5:443"), ck.source, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.SetReceiveCounter(func(context.Context, contracts.Generation) (uint64, error) { return rx, nil })
	_ = m.Tick(context.Background(), now)
	now = now.Add(2 * time.Minute)
	ck.handshake = now.Add(-30 * time.Second) // session alive, no new handshake after the move
	if err := m.Tick(context.Background(), now); err != nil || len(b.puts) != 1 {
		t.Fatal("no hop", err)
	}
	_ = m.Tick(context.Background(), now.Add(5*time.Second))
	if m.Status().State != devicepolicy.MobilityProbing {
		t.Fatal("confirmed without evidence")
	}
	rx += 148 // authenticated keepalive reply arrived via the new endpoint
	_ = m.Tick(context.Background(), now.Add(6*time.Second))
	if s := m.Status(); s.State != devicepolicy.MobilityConfirmed || s.Rollbacks != 0 {
		t.Fatalf("status %+v", s)
	}
}
