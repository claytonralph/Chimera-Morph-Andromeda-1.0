// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"context"
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Deterministic, synchronous test double. No cryptographic or network claims.
type mock struct {
	mu             sync.Mutex
	g              c.Generation
	active, closed bool
	events         []c.Event
	peers          map[c.PeerID][32]byte
	fail           bool
	inbound        c.OpaquePacket
	outbound       chan c.OpaquePacket
	done           chan struct{}
	state          c.State
}

func (m *mock) Capabilities() c.Capabilities {
	return c.Capabilities{Supported: c.CapabilityPeers | c.CapabilityKeys | c.CapabilityEvents | c.CapabilityOpaquePackets}
}
func (m *mock) ev(k c.EventKind) {
	m.events = append(m.events, c.Event{Generation: m.g, Sequence: uint64(len(m.events) + 1), Kind: k, State: m.state})
}
func (m *mock) Start(ctx context.Context, g c.Generation, r c.Capability) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	if m.closed {
		return c.ErrClosed
	}
	if g == 0 {
		return c.ErrInvalidGeneration
	}
	if g <= m.g {
		return c.ErrStaleGeneration
	}
	if m.active {
		return c.ErrActive
	}
	if e := c.CheckCapabilities(m, r); e != nil {
		return e
	}
	m.g = g
	m.events = nil
	if m.fail {
		m.state = c.StateFailed
		m.ev(c.EventFailed)
		return c.ErrBackendFailure
	}
	m.active = true
	m.state = c.StateInitialised
	m.peers = map[c.PeerID][32]byte{}
	m.inbound = c.OpaquePacket{}
	m.outbound = make(chan c.OpaquePacket, 1)
	m.done = make(chan struct{})
	m.ev(c.EventStarted)
	return nil
}
func (m *mock) check(ctx context.Context, g c.Generation) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if g == 0 || g != m.g {
		return c.ErrStaleGeneration
	}
	return nil
}
func (m *mock) live(ctx context.Context, g c.Generation) error {
	if e := m.check(ctx, g); e != nil {
		return e
	}
	if !m.active {
		return c.ErrInactive
	}
	return nil
}
func (m *mock) Stop(ctx context.Context, g c.Generation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx, g); e != nil {
		return e
	}
	m.stopLocked()
	return nil
}
func (m *mock) stopLocked() {
	if m.active {
		m.active = false
		close(m.done)
		m.state = c.StateDisconnected
		m.ev(c.EventStopped)
		m.peers = nil
		m.inbound = c.OpaquePacket{}
	}
}
func (m *mock) Close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	m.closed = true
	m.stopLocked()
	return nil
}
func (m *mock) Health(ctx context.Context, g c.Generation) (c.Health, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx, g); e != nil {
		return c.Health{}, e
	}
	return c.Health{Generation: g, State: m.state}, nil
}
func (m *mock) Events(ctx context.Context, g c.Generation, a uint64) ([]c.Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx, g); e != nil {
		return nil, e
	}
	if a > uint64(len(m.events)) {
		return nil, c.ErrEventGap
	}
	return append([]c.Event(nil), m.events[a:]...), nil
}
func (m *mock) PutPeer(ctx context.Context, g c.Generation, p c.PeerSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.live(ctx, g); e != nil {
		return e
	}
	if _, ok := m.peers[p.ID]; !ok {
		m.peers[p.ID] = [32]byte{}
	}
	return nil
}
func (m *mock) RemovePeer(ctx context.Context, g c.Generation, id c.PeerID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.live(ctx, g); e != nil {
		return e
	}
	delete(m.peers, id)
	return nil
}
func (m *mock) ReadPeerSecret(ctx context.Context, g c.Generation, id c.PeerID) ([32]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.live(ctx, g); e != nil {
		return [32]byte{}, e
	}
	k, ok := m.peers[id]
	if !ok {
		return k, c.ErrPeerNotFound
	}
	return k, nil
}
func (m *mock) WritePeerSecret(ctx context.Context, g c.Generation, id c.PeerID, k [32]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.live(ctx, g); e != nil {
		return e
	}
	if _, ok := m.peers[id]; !ok {
		return c.ErrPeerNotFound
	}
	m.peers[id] = k
	return nil
}
func (m *mock) SendEncrypted(ctx context.Context, g c.Generation, p c.OpaquePacket) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.live(ctx, g); e != nil {
		return e
	}
	if len(p.Bytes) == 0 {
		return c.ErrInvalidPacket
	}
	m.inbound = c.OpaquePacket{Endpoint: p.Endpoint, Bytes: append([]byte(nil), p.Bytes...)}
	return nil
}
func (m *mock) ReceiveEncrypted(ctx context.Context, g c.Generation) (c.OpaquePacket, error) {
	m.mu.Lock()
	if e := m.live(ctx, g); e != nil {
		m.mu.Unlock()
		return c.OpaquePacket{}, e
	}
	out, done := m.outbound, m.done
	m.mu.Unlock()
	select {
	case <-ctx.Done():
		return c.OpaquePacket{}, ctx.Err()
	case <-done:
		return c.OpaquePacket{}, c.ErrInactive
	case p := <-out:
		m.mu.Lock()
		defer m.mu.Unlock()
		if e := m.live(ctx, g); e != nil {
			return c.OpaquePacket{}, e
		}
		return c.OpaquePacket{Endpoint: p.Endpoint, Bytes: append([]byte(nil), p.Bytes...)}, nil
	}
}
func TestMockConformance(t *testing.T) { Run(t, func(*testing.T) c.Backend { return &mock{} }) }
func TestMockFailureAndRecovery(t *testing.T) {
	ctx := context.Background()
	m := &mock{fail: true}
	must(t, m.Start(ctx, 1, 0), c.ErrBackendFailure)
	h, e := m.Health(ctx, 1)
	must(t, e, nil)
	if h.State != c.StateFailed {
		t.Fatal(h)
	}
	m.fail = false
	must(t, m.Start(ctx, 2, 0), nil)
	m.state = c.StateReboundUnverified
	h, e = m.Health(ctx, 2)
	must(t, e, nil)
	if h.State == c.StateVerifiedDataplane {
		t.Fatal("rebind is not verified traffic")
	}
	endpoint := netip.MustParseAddrPort("127.0.0.1:1234")
	buf := []byte{1, 2, 3}
	must(t, m.SendEncrypted(ctx, 2, c.OpaquePacket{Endpoint: endpoint, Bytes: buf}), nil)
	buf[0] = 9
	if m.inbound.Bytes[0] != 1 || m.inbound.Endpoint != endpoint {
		t.Fatal("input alias or endpoint mismatch")
	}
	// The fixture injects outbound ciphertext independently; no inbound echo is implied.
	outbound := []byte{4, 5, 6}
	m.outbound <- c.OpaquePacket{Endpoint: endpoint, Bytes: outbound}
	p, e := m.ReceiveEncrypted(ctx, 2)
	must(t, e, nil)
	if p.Endpoint != endpoint {
		t.Fatal("endpoint mismatch")
	}
	p.Bytes[0] = 8
	if outbound[0] != 4 {
		t.Fatal("output alias")
	}
}
func TestMockPacketWaitCancellationAndStop(t *testing.T) {
	ctx := context.Background()
	m := &mock{}
	must(t, m.Start(ctx, 1, 0), nil)
	deadline, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	_, e := m.ReceiveEncrypted(deadline, 1)
	must(t, e, context.DeadlineExceeded)
	result := make(chan error, 1)
	go func() { _, e := m.ReceiveEncrypted(ctx, 1); result <- e }()
	must(t, m.Stop(ctx, 1), nil)
	select {
	case e := <-result:
		must(t, e, c.ErrInactive)
	case <-time.After(time.Second):
		t.Fatal("receive did not terminate on stop")
	}
}

// A key-only fixture starts with a configured peer but does not advertise
// independent peer mutation. Test it without bypassing capability negotiation.
type configuredKeyOnly struct{ mock }

func (m *configuredKeyOnly) Capabilities() c.Capabilities {
	return c.Capabilities{Supported: c.CapabilityKeys}
}
func (m *configuredKeyOnly) Start(ctx context.Context, g c.Generation, r c.Capability) error {
	if e := c.CheckCapabilities(m, r); e != nil {
		return e
	}
	if e := m.mock.Start(ctx, g, r); e != nil {
		return e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers["configured"] = [32]byte{7}
	return nil
}
func TestConfiguredKeyOnlyConformance(t *testing.T) {
	RunKeyManager(t, func(*testing.T) c.Backend { return &configuredKeyOnly{} }, "configured")
}
