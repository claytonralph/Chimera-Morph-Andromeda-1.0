// SPDX-License-Identifier: Apache-2.0

package pq

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

func key(b byte) Key {
	var k Key
	for i := range k {
		k[i] = b
	}
	return k
}

var (
	clientStatic = key(0xc1)
	serverStatic = key(0x5e)
	baseKey      = key(0x42)
)

func TestExchangeAgreesOnNewKey(t *testing.T) {
	c, hello, err := StartExchange(rand.Reader, baseKey, clientStatic, serverStatic)
	if err != nil || len(hello) != helloSize || len(hello) > 1420-28 {
		t.Fatal(err, len(hello))
	}
	s, reply, err := Respond(rand.Reader, baseKey, clientStatic, serverStatic, hello)
	if err != nil || len(reply) != replySize {
		t.Fatal(err)
	}
	confirm, err := c.HandleReply(reply)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := s.HandleConfirm(confirm)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.HandleAck(ack); err != nil {
		t.Fatal(err)
	}
	if c.NextKey() != s.NextKey() || c.NextKey() == baseKey || c.NextKey() == (Key{}) {
		t.Fatal("keys differ or did not change")
	}
	// Repeated messages are answered identically.
	if again, err := c.HandleReply(reply); err != nil || !bytes.Equal(again, confirm) {
		t.Fatal("repeated reply", err)
	}
	if again, err := s.HandleConfirm(confirm); err != nil || !bytes.Equal(again, ack) {
		t.Fatal("repeated confirm", err)
	}
}

func TestExchangeKeysAreFresh(t *testing.T) {
	seen := map[Key]bool{}
	for range 4 {
		c, hello, _ := StartExchange(rand.Reader, baseKey, clientStatic, serverStatic)
		_, reply, _ := Respond(rand.Reader, baseKey, clientStatic, serverStatic, hello)
		if _, err := c.HandleReply(reply); err != nil {
			t.Fatal(err)
		}
		if seen[c.NextKey()] {
			t.Fatal("repeated key")
		}
		seen[c.NextKey()] = true
	}
}

func TestExchangeRejectsTampering(t *testing.T) {
	c, hello, _ := StartExchange(rand.Reader, baseKey, clientStatic, serverStatic)
	// Every byte of the hello is authenticated.
	for _, i := range []int{4, header, header + nonceSize, header + nonceSize + 40, len(hello) - 1} {
		bad := bytes.Clone(hello)
		bad[i] ^= 1
		if _, _, err := Respond(rand.Reader, baseKey, clientStatic, serverStatic, bad); err == nil {
			t.Fatal("tampered hello accepted at", i)
		}
	}
	// A server with another current key refuses.
	if _, _, err := Respond(rand.Reader, key(9), clientStatic, serverStatic, hello); !errors.Is(err, ErrAuth) {
		t.Fatal("wrong current key accepted", err)
	}
	s, reply, _ := Respond(rand.Reader, baseKey, clientStatic, serverStatic, hello)
	for _, i := range []int{header + nonceSize, header + nonceSize + 100, len(reply) - macSize - 1, len(reply) - 1} {
		bad := bytes.Clone(reply)
		bad[i] ^= 1
		if _, err := c.HandleReply(bad); err == nil {
			t.Fatal("tampered reply accepted at", i)
		}
	}
	// A server that believes in other static keys derives another key.
	c2, hello2, _ := StartExchange(rand.Reader, baseKey, clientStatic, serverStatic)
	_, reply2, _ := Respond(rand.Reader, baseKey, key(1), serverStatic, hello2)
	if _, err := c2.HandleReply(reply2); !errors.Is(err, ErrAuth) {
		t.Fatal("static key mismatch accepted", err)
	}
	confirm, _ := c.HandleReply(reply)
	bad := bytes.Clone(confirm)
	bad[len(bad)-1] ^= 1
	if _, err := s.HandleConfirm(bad); err == nil {
		t.Fatal("tampered confirm accepted")
	}
	ack, _ := s.HandleConfirm(confirm)
	bad = bytes.Clone(ack)
	bad[len(bad)-1] ^= 1
	if c.HandleAck(bad) == nil {
		t.Fatal("tampered ack accepted")
	}
	// Messages of another exchange are refused.
	if _, err := c2.HandleReply(reply); !errors.Is(err, ErrNonce) {
		t.Fatal("foreign reply", err)
	}
}

func TestKeyringCandidatesAndAdopt(t *testing.T) {
	k := NewKeyring(baseKey)
	if len(k.Candidates()) != 1 {
		t.Fatal("fresh keyring has alternatives")
	}
	k.Advance(key(1), time.Now())
	k.Advance(key(2), time.Now())
	if c := k.Candidates(); len(c) != 3 || c[0] != key(2) || c[1] != key(1) || c[2] != baseKey || k.Renewals != 2 {
		t.Fatal("unexpected candidates", c)
	}
	if k.Adopt(key(7)) || k.Current != key(2) {
		t.Fatal("adopted an unknown key")
	}
	if !k.Adopt(baseKey) || k.Current != baseKey {
		t.Fatal("did not adopt the base key")
	}
}

func TestStoreRoundTrip(t *testing.T) {
	s := NewStore()
	k := NewKeyring(baseKey)
	k.Advance(key(3), time.Unix(1700000000, 0))
	s.Save(clientStatic, serverStatic, k)
	s.Save(clientStatic, key(8), NewKeyring(baseKey))
	raw, err := s.Encode()
	if err != nil || bytes.Contains(raw, baseKey[:]) {
		t.Fatal("encode", err)
	}
	d, err := DecodeStore(raw)
	if err != nil {
		t.Fatal(err)
	}
	got := d.Load(clientStatic, serverStatic, baseKey)
	if got.Current != key(3) || got.Previous != baseKey || got.Renewals != 1 || !got.RenewedAt.Equal(k.RenewedAt) {
		t.Fatalf("round trip lost state: %+v", got)
	}
	// A new profile key starts over.
	if fresh := d.Load(clientStatic, serverStatic, key(5)); fresh.Current != key(5) || fresh.Renewals != 0 {
		t.Fatal("stale keyring for a new profile")
	}
	d.Retain(clientStatic, []Key{serverStatic})
	if d.Load(clientStatic, key(8), baseKey).Renewals != 0 || len(d.entries) != 1 {
		t.Fatal("retain kept a revoked peer")
	}
	for _, bad := range [][]byte{nil, []byte("{"), []byte(`{"version":2}`), make([]byte, MaxStoreSize+1)} {
		if _, err := DecodeStore(bad); err == nil {
			t.Fatal("accepted a damaged store")
		}
	}
}

// fakeTunnel models the tunnel handshake: it completes only while both
// sides hold the same preshared key.
type fakeTunnel struct {
	mu                   sync.Mutex
	clientPSK, serverPSK Key
	last                 time.Time
	noRekey              bool // only requested handshakes happen
}

func (f *fakeTunnel) tryHandshake() {
	if f.clientPSK == f.serverPSK {
		f.last = time.Now()
	}
}

type clientSide struct{ *fakeTunnel }
type serverSide struct{ *fakeTunnel }

func (c clientSide) SetPSK(_, psk Key) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clientPSK = psk
	return nil
}
func (c clientSide) ForceHandshake(Key) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tryHandshake()
	return nil
}
func (c clientSide) LastHandshake(Key) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}
func (s serverSide) SetPSK(_, psk Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverPSK = psk
	return nil
}
func (s serverSide) ForceHandshake(Key) error { return nil }
func (s serverSide) LastHandshake(Key) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

type harness struct {
	tun    *fakeTunnel
	client *Client
	server *Server
	drop   func(msg []byte, toServer bool) bool
	cancel context.CancelFunc
	done   sync.WaitGroup
}

var fast = Timing{FirstRenewal: 20 * time.Millisecond, Interval: 150 * time.Millisecond, Retry: 50 * time.Millisecond, Retransmit: 10 * time.Millisecond, Attempts: 4, Verify: 60 * time.Millisecond, Stale: 120 * time.Millisecond, ServerSlot: 100 * time.Millisecond, Tick: 5 * time.Millisecond}

func newHarness(clientRing, serverRing Keyring, drop func([]byte, bool) bool) *harness {
	return newHarnessWith(clientRing, serverRing, drop, nil)
}

func newHarnessWith(clientRing, serverRing Keyring, drop func([]byte, bool) bool, prepare func(*fakeTunnel)) *harness {
	h := &harness{tun: &fakeTunnel{clientPSK: clientRing.Current, serverPSK: serverRing.Current}, drop: drop}
	if prepare != nil {
		prepare(h.tun)
	}
	if h.drop == nil {
		h.drop = func([]byte, bool) bool { return false }
	}
	h.server = &Server{Tunnel: serverSide{h.tun}, Local: serverStatic, Timing: fast}
	h.server.AddPeer(clientStatic, serverRing)
	toClient := make(chan []byte, 8)
	h.client = &Client{Tunnel: clientSide{h.tun}, Local: clientStatic, Remote: serverStatic, Ring: clientRing, Timing: fast,
		Send: func(m []byte) error {
			if h.drop(m, true) {
				return nil
			}
			reply, _ := h.server.Handle(clientStatic, m)
			if reply != nil && !h.drop(reply, false) {
				toClient <- reply
			}
			return nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done.Add(2)
	go func() { defer h.done.Done(); h.client.Run(ctx, toClient) }()
	go func() {
		defer h.done.Done()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tick.C:
				h.server.Tick(now)
				// The tunnel rekeys on its own while traffic flows.
				h.tun.mu.Lock()
				if !h.tun.noRekey && now.Sub(h.tun.last) > 40*time.Millisecond {
					h.tun.tryHandshake()
				}
				h.tun.mu.Unlock()
			}
		}
	}()
	return h
}

func (h *harness) stop() { h.cancel(); h.done.Wait() }

func (h *harness) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for", what, h.client.Status())
}

func (h *harness) agreed() bool {
	h.tun.mu.Lock()
	defer h.tun.mu.Unlock()
	return h.tun.clientPSK == h.tun.serverPSK && time.Since(h.tun.last) < 30*time.Millisecond
}

func TestRenewalsKeepTheTunnelUp(t *testing.T) {
	h := newHarness(NewKeyring(baseKey), NewKeyring(baseKey), nil)
	defer h.stop()
	h.waitFor(t, "three renewals", func() bool {
		return h.client.Status().Session >= 3 && h.client.Status().State == "active" && h.agreed()
	})
	h.tun.mu.Lock()
	defer h.tun.mu.Unlock()
	if h.tun.clientPSK == baseKey {
		t.Fatal("key never changed")
	}
}

func TestLostAckIsRecovered(t *testing.T) {
	var mu sync.Mutex
	acks := 0
	h := newHarness(NewKeyring(baseKey), NewKeyring(baseKey), func(m []byte, toServer bool) bool {
		kind, _, _ := Peek(m)
		mu.Lock()
		defer mu.Unlock()
		if !toServer && kind == typeAck {
			acks++
			return acks <= fast.Attempts+2 // every ack of the first renewal
		}
		return false
	})
	defer h.stop()
	h.waitFor(t, "renewal without ack", func() bool { return h.client.Status().Session >= 2 && h.agreed() })
}

func TestLostConfirmFallsBack(t *testing.T) {
	var mu sync.Mutex
	dropped := 0
	h := newHarness(NewKeyring(baseKey), NewKeyring(baseKey), func(m []byte, toServer bool) bool {
		kind, _, _ := Peek(m)
		mu.Lock()
		defer mu.Unlock()
		if toServer && kind == typeConfirm && dropped < fast.Attempts {
			dropped++
			return true // the server never installs the first renewal
		}
		return false
	})
	defer h.stop()
	// The client tries the unconfirmed key, fails, returns to the old one,
	// and later renews normally.
	h.waitFor(t, "recovery and a later renewal", func() bool {
		s := h.client.Status()
		return s.Session >= 2 && s.State == "active" && h.agreed()
	})
}

// OFF while the server's answer is still on its way: the server has the new key
// already, and the next session has to know it.
func TestStoppedBeforeTheAckArrives(t *testing.T) {
	for _, arrived := range []bool{true, false} {
		tun := &fakeTunnel{clientPSK: baseKey, serverPSK: baseKey}
		server := &Server{Tunnel: serverSide{tun}, Local: serverStatic, Timing: fast}
		server.AddPeer(clientStatic, NewKeyring(baseKey))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		toClient := make(chan []byte, 8)
		saved := NewKeyring(baseKey)
		client := &Client{Tunnel: clientSide{tun}, Local: clientStatic, Remote: serverStatic, Ring: saved, Timing: fast,
			Save: func(k Keyring) { saved = k },
			Send: func(m []byte) error {
				if kind, _, _ := Peek(m); kind == typeConfirm {
					if arrived {
						_, _ = server.Handle(clientStatic, m)
					}
					cancel()
					return nil
				}
				if reply, _ := server.Handle(clientStatic, m); reply != nil {
					toClient <- reply
				}
				return nil
			}}
		client.Run(ctx, toClient)
		if ctx.Err() == nil || (tun.serverPSK != baseKey) != arrived {
			t.Fatal("the test did not get there")
		}
		// The server's key comes first if it changed, and is known if not.
		if arrived && saved.Current != tun.serverPSK {
			t.Error("the next session starts with a key that the server has replaced")
		}
		if !slices.Contains(saved.Candidates(), tun.serverPSK) {
			t.Error("the next session cannot find the server's key")
		}
	}
}

func TestServerRecoversDeviceThatLostItsKeys(t *testing.T) {
	ring := NewKeyring(baseKey)
	ring.Advance(key(1), time.Now())
	ring.Advance(key(2), time.Now())
	// The device was reinstalled: it only knows the profile key.
	h := newHarness(NewKeyring(baseKey), ring, nil)
	defer h.stop()
	h.waitFor(t, "reconnect and renew", func() bool { return h.client.Status().Session >= 1 && h.agreed() })
	if st, _ := h.server.PeerStatus(clientStatic); st.State != "active" {
		t.Fatal("server still recovering", st)
	}
}

func TestServerIgnoresUnknownPeers(t *testing.T) {
	s := &Server{Tunnel: serverSide{&fakeTunnel{}}, Local: serverStatic}
	_, hello, _ := StartExchange(rand.Reader, baseKey, clientStatic, serverStatic)
	if _, err := s.Handle(clientStatic, hello); !errors.Is(err, ErrUnknownPeer) {
		t.Fatal(err)
	}
	if _, err := s.Handle(clientStatic, []byte("junk")); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func FuzzMessages(f *testing.F) {
	c, hello, _ := StartExchange(rand.Reader, baseKey, clientStatic, serverStatic)
	s, reply, _ := Respond(rand.Reader, baseKey, clientStatic, serverStatic, hello)
	confirm, _ := c.HandleReply(reply)
	ack, _ := s.HandleConfirm(confirm)
	for _, m := range [][]byte{hello, reply, confirm, ack, nil, []byte("CPQ1")} {
		f.Add(m)
	}
	f.Fuzz(func(t *testing.T, m []byte) {
		_, _, _ = Peek(m)
		_, _, _ = Respond(rand.Reader, baseKey, clientStatic, serverStatic, m)
		_, _ = c.HandleReply(m)
		_ = c.HandleAck(m)
		_, _ = s.HandleConfirm(m)
		_, _ = DecodeStore(m)
	})
}

func TestHandshakeBeforeStartCounts(t *testing.T) {
	ring := NewKeyring(baseKey)
	ring.Advance(key(1), time.Now())
	srv := ring
	h := newHarnessWith(ring, srv, nil, func(tun *fakeTunnel) { tun.last, tun.noRekey = time.Now(), true })
	defer h.stop()
	seen := map[string]bool{}
	h.waitFor(t, "a renewal", func() bool {
		seen[h.client.Status().State] = true
		return h.client.Status().Session >= 1
	})
	if seen["recovering"] {
		t.Fatal("a session whose handshake preceded the loop went into recovery")
	}
}
