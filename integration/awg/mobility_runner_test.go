// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	c "chimera.dev/contracts"
)

type fakeMobilityDevice struct {
	mu   sync.Mutex
	sets []string
	get  string
	fail bool
}

func (d *fakeMobilityDevice) IpcSet(s string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail {
		return errors.New("private_key=secret")
	}
	d.sets = append(d.sets, s)
	return nil
}
func (d *fakeMobilityDevice) IpcGet() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.get, nil
}

func mobilityConfig(mode string, interval uint32, pool ...string) Config {
	var cfg Config
	cfg.Interface.ChimeraMobility = true
	cfg.Interface.MobilityMode = mode
	cfg.Interface.MobilityIntervalSeconds = interval
	cfg.Peers = []PeerConfig{
		{PublicKey: strings.Repeat("ab", 32), Endpoint: "198.51.100.1:443", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.8.0.1/32")}, EndpointPool: pool},
		{PublicKey: strings.Repeat("cd", 32), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.8.0.3/32")}},
	}
	return cfg
}

func TestMobilityPoliciesFromProfile(t *testing.T) {
	if p, k, err := mobilityPolicies(Config{}); err != nil || p != nil || k != nil {
		t.Fatal("mobility planned without a mode")
	}
	p, keys, err := mobilityPolicies(mobilityConfig("porthop", 60, "198.51.100.1:8443", "198.51.100.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 1 || p[0].Peer != "peer-1" || len(p[0].Candidates) != 2 || p[0].Interval != time.Minute || keys["peer-1"] != strings.Repeat("ab", 32) {
		t.Fatalf("policy %+v keys %v", p, keys)
	}
	for name, cfg := range map[string]Config{
		"port hop to another ip": mobilityConfig("porthop", 60, "203.0.113.5:443"),
		"ip hop same ip":         mobilityConfig("iphop", 60, "198.51.100.1:8443"),
		"no pool":                mobilityConfig("failover", 0),
		"unknown":                mobilityConfig("warp", 0, "203.0.113.5:443"),
	} {
		if _, _, err := mobilityPolicies(cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDeviceMobilityBackendAppliesEndpointOnly(t *testing.T) {
	d := &fakeMobilityDevice{}
	key := strings.Repeat("ab", 32)
	b := &deviceMobilityBackend{dev: d, keys: map[c.PeerID]string{"peer-1": key}, gen: 1}
	spec := c.PeerSpec{ID: "peer-1", Endpoint: netip.MustParseAddrPort("198.51.100.1:8443"), Allowed: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	if err := b.PutPeer(context.Background(), 1, spec); err != nil {
		t.Fatal(err)
	}
	want := "public_key=" + key + "\nupdate_only=true\nendpoint=198.51.100.1:8443\n"
	if len(d.sets) != 1 || d.sets[0] != want {
		t.Fatalf("uapi %q", d.sets)
	}
	if err := b.PutPeer(context.Background(), 2, spec); !errors.Is(err, c.ErrStaleGeneration) {
		t.Fatal(err)
	}
	spec.ID = "peer-9"
	if err := b.PutPeer(context.Background(), 1, spec); !errors.Is(err, c.ErrPeerNotFound) {
		t.Fatal(err)
	}
	d.fail = true
	spec.ID = "peer-1"
	if err := b.PutPeer(context.Background(), 1, spec); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("device detail leaked: %v", err)
	}
}

func TestPeerHandshakeByKey(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	raw := fmt.Sprintf("private_key=x\npublic_key=%s\nlast_handshake_time_sec=0\npublic_key=%s\nlast_handshake_time_sec=%d\nlast_handshake_time_nsec=5\n", strings.Repeat("cd", 32), strings.Repeat("ab", 32), now.Unix()-10)
	if got := peerHandshakeByKey(raw, strings.Repeat("ab", 32), now); !got.Equal(time.Unix(now.Unix()-10, 5)) {
		t.Fatal(got)
	}
	if got := peerHandshakeByKey(raw, strings.Repeat("cd", 32), now); !got.IsZero() {
		t.Fatal("zero handshake treated as evidence")
	}
	future := fmt.Sprintf("public_key=%s\nlast_handshake_time_sec=%d\n", strings.Repeat("ab", 32), now.Unix()+3600)
	if got := peerHandshakeByKey(future, strings.Repeat("ab", 32), now); !got.IsZero() {
		t.Fatal("future handshake accepted")
	}
	// The next peer's values never leak into the requested peer.
	next := fmt.Sprintf("public_key=%s\npublic_key=%s\nlast_handshake_time_sec=%d\n", strings.Repeat("ab", 32), strings.Repeat("cd", 32), now.Unix()-5)
	if got := peerHandshakeByKey(next, strings.Repeat("ab", 32), now); !got.IsZero() {
		t.Fatal("another peer's handshake attributed")
	}
}

func TestMobilityRunnerStartsAndStops(t *testing.T) {
	p, keys, err := mobilityPolicies(mobilityConfig("failover", 0, "203.0.113.5:443"))
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeMobilityDevice{}
	stopped := make(chan struct{})
	var logs []string
	var mu sync.Mutex
	r, err := startMobility(d, stopped, p, keys, func(level, f string, a ...any) { mu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); mu.Unlock() })
	if err != nil || r == nil {
		t.Fatal(err)
	}
	st := r.statuses()
	if len(st) != 1 || st[0].Peer != "peer-1" || st[0].Mode != "failover" || st[0].Current != "198.51.100.1:443" {
		t.Fatalf("statuses %+v", st)
	}
	var none *mobilityRunner
	if none.statuses() != nil {
		t.Fatal("nil runner status")
	}
	done := make(chan struct{})
	go func() { r.stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runner did not stop")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(logs) == 0 || !strings.Contains(logs[0], "mode=failover") {
		t.Fatalf("logs %v", logs)
	}
	var nilRunner *mobilityRunner
	nilRunner.stop()
}

func TestPeerReceiveCounter(t *testing.T) {
	a, b := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	d := &fakeMobilityDevice{get: "public_key=" + b + "\nrx_bytes=7\npublic_key=" + a + "\nrx_bytes=4242\n"}
	be := &deviceMobilityBackend{dev: d, keys: map[c.PeerID]string{"peer-1": a, "peer-2": b}, gen: 1}
	if n, err := be.received(context.Background(), 1, "peer-1"); err != nil || n != 4242 {
		t.Fatal(n, err)
	}
	if n, err := be.received(context.Background(), 1, "peer-2"); err != nil || n != 7 {
		t.Fatal(n, err)
	}
	d.get = "public_key=" + a + "\npublic_key=" + b + "\nrx_bytes=9\n"
	if _, err := be.received(context.Background(), 1, "peer-1"); err == nil {
		t.Fatal("another peer's counter attributed")
	}
}
