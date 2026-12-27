// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package awgadapter

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	c "chimera.dev/contracts"
	"chimera.dev/coreruntime"
)

// mobilityPeerID is the opaque contract identity of configured peer i.
func mobilityPeerID(i int) c.PeerID { return c.PeerID("peer-" + strconv.Itoa(i+1)) }

var mobilityModes = map[string]coreruntime.MobilityMode{
	"porthop":    coreruntime.MobilityPortHop,
	"iphop":      coreruntime.MobilityIPHop,
	"failover":   coreruntime.MobilityFailover,
	"verifiedip": coreruntime.MobilityVerifiedIPFailover,
}

// mobilityPolicies projects the profile into Chimera Core mobility policies,
// one per peer with an EndpointPool, and the PeerID -> UAPI public key map.
// It is called before any device exists so a bad policy refuses the connect.
func mobilityPolicies(cfg Config) ([]coreruntime.MobilityPolicy, map[c.PeerID]string, error) {
	if !cfg.Interface.MobilityActive() {
		return nil, nil, nil
	}
	mode, ok := mobilityModes[cfg.Interface.MobilityMode]
	if !ok {
		return nil, nil, errors.New("unsupported ChimeraMobilityMode")
	}
	var policies []coreruntime.MobilityPolicy
	dropped := false
	keys := map[c.PeerID]string{}
	for i, p := range cfg.Peers {
		if len(p.EndpointPool) == 0 {
			continue
		}
		home, err := netip.ParseAddrPort(p.Endpoint)
		if err != nil {
			return nil, nil, fmt.Errorf("peer %d: mobility needs a literal Endpoint", i+1)
		}
		candidates := []netip.AddrPort{home}
		for _, s := range p.EndpointPool {
			ap, err := netip.ParseAddrPort(s)
			if err != nil {
				return nil, nil, fmt.Errorf("peer %d: invalid EndpointPool entry", i+1)
			}
			if home.Addr().Is4() && ap.Addr().Is6() && fullTunnelRequested(cfg) {
				// Only Autopilot knows whether the network leads there. Where it
				// does not, the packets would go into the tunnel itself.
				dropped = true
				continue
			}
			if ap != home {
				candidates = append(candidates, ap)
			}
		}
		if len(candidates) == 1 && dropped {
			continue
		}
		policy := coreruntime.MobilityPolicy{Peer: mobilityPeerID(i), Allowed: p.AllowedIPs, Home: home,
			Candidates: candidates, Mode: mode, Interval: time.Duration(cfg.Interface.MobilityIntervalSeconds) * time.Second}
		if err := coreruntime.ValidateMobilityPolicy(policy); err != nil {
			return nil, nil, fmt.Errorf("peer %d: Chimera mobility policy: %w", i+1, err)
		}
		policies = append(policies, policy)
		keys[policy.Peer] = p.PublicKey
	}
	if len(policies) == 0 && dropped {
		return nil, nil, nil
	}
	if len(policies) == 0 {
		return nil, nil, errors.New("ChimeraMobilityMode requires a peer with EndpointPool")
	}
	return policies, keys, nil
}

// mobilityDevice is the narrow device surface mobility needs; *awgdevice.Device
// satisfies it.
type mobilityDevice interface {
	IpcSet(string) error
	IpcGet() (string, error)
}

// deviceMobilityBackend exposes one running device to Chimera Core through
// contracts.PeerManager. It applies endpoint-only, update_only changes to
// configured peers; it can never create a peer or touch keys or routes.
type deviceMobilityBackend struct {
	dev  mobilityDevice
	keys map[c.PeerID]string
	gen  c.Generation
}

func (b *deviceMobilityBackend) Capabilities() c.Capabilities {
	return c.Capabilities{Supported: c.CapabilityPeers}
}
func (b *deviceMobilityBackend) Start(context.Context, c.Generation, c.Capability) error {
	return c.ErrUnsupported
}
func (b *deviceMobilityBackend) Stop(context.Context, c.Generation) error { return c.ErrUnsupported }
func (b *deviceMobilityBackend) Close(context.Context) error              { return nil }
func (b *deviceMobilityBackend) Health(context.Context, c.Generation) (c.Health, error) {
	return c.Health{}, c.ErrUnsupported
}

func (b *deviceMobilityBackend) PutPeer(ctx context.Context, g c.Generation, spec c.PeerSpec) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if g != b.gen {
		return c.ErrStaleGeneration
	}
	key, ok := b.keys[spec.ID]
	if !ok {
		return c.ErrPeerNotFound
	}
	if !spec.Endpoint.IsValid() || spec.Endpoint.Port() == 0 {
		return c.ErrBackendFailure
	}
	if err := b.dev.IpcSet("public_key=" + key + "\nupdate_only=true\nendpoint=" + spec.Endpoint.String() + "\n"); err != nil {
		return c.ErrBackendFailure // never echo device or key detail
	}
	return nil
}

func (b *deviceMobilityBackend) RemovePeer(context.Context, c.Generation, c.PeerID) error {
	return c.ErrUnsupported
}

// handshake returns the latest authenticated handshake of one peer.
func (b *deviceMobilityBackend) handshake(ctx context.Context, g c.Generation, id c.PeerID) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if g != b.gen {
		return time.Time{}, c.ErrStaleGeneration
	}
	key, ok := b.keys[id]
	if !ok {
		return time.Time{}, c.ErrPeerNotFound
	}
	raw, err := b.dev.IpcGet()
	if err != nil {
		return time.Time{}, c.ErrBackendFailure
	}
	return peerHandshakeByKey(raw, key, time.Now()), nil
}

// received returns one peer's authenticated receive byte counter.
func (b *deviceMobilityBackend) received(ctx context.Context, g c.Generation, id c.PeerID) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if g != b.gen {
		return 0, c.ErrStaleGeneration
	}
	key, ok := b.keys[id]
	if !ok {
		return 0, c.ErrPeerNotFound
	}
	raw, err := b.dev.IpcGet()
	if err != nil {
		return 0, c.ErrBackendFailure
	}
	n, ok := peerUAPIValue(raw, key, "rx_bytes")
	if !ok {
		return 0, c.ErrBackendFailure
	}
	return strconv.ParseUint(n, 10, 64)
}

// peerUAPIValue returns field of the peer section whose public_key is key.
func peerUAPIValue(raw, key, field string) (string, bool) {
	in := false
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		if k == "public_key" {
			if in {
				return "", false
			}
			in = strings.EqualFold(v, key)
			continue
		}
		if in && k == field {
			return v, true
		}
	}
	return "", false
}

// peerHandshakeByKey reads one peer's handshake time from UAPI get output.
// A missing, zero or future time is no evidence and returns the zero time.
func peerHandshakeByKey(raw, key string, now time.Time) time.Time {
	var sec, nsec int64
	in := false
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		if k == "public_key" && in {
			break // the next peer's section starts; ours is complete
		}
		switch k {
		case "public_key":
			in = strings.EqualFold(v, key)
		case "last_handshake_time_sec":
			if in {
				sec, _ = strconv.ParseInt(v, 10, 64)
			}
		case "last_handshake_time_nsec":
			if in {
				nsec, _ = strconv.ParseInt(v, 10, 64)
			}
		}
	}
	if sec <= 0 || nsec < 0 || nsec >= int64(time.Second) {
		return time.Time{}
	}
	t := time.Unix(sec, nsec)
	if t.After(now.Add(time.Minute)) {
		return time.Time{}
	}
	return t
}

// mobilityRunner ticks one Chimera Core MobilityController per pooled peer.
type mobilityRunner struct {
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	mode        string
	peers       []c.PeerID
	controllers []*coreruntime.MobilityController
}

// statuses reports every controller; safe to call while the runner ticks.
func (r *mobilityRunner) statuses() []c.MobilityPeerStatus {
	if r == nil {
		return nil
	}
	out := make([]c.MobilityPeerStatus, 0, len(r.controllers))
	for i, m := range r.controllers {
		s := m.Status()
		out = append(out, c.MobilityPeerStatus{Peer: r.peers[i], Mode: r.mode, Current: s.Current.String(), State: s.State,
			LastResult: s.LastResult, Switches: s.Switches, Confirmed: s.Confirmed, Rollbacks: s.Rollbacks, Failures: s.Failures})
	}
	return out
}

func startMobility(dev mobilityDevice, stopped <-chan struct{}, policies []coreruntime.MobilityPolicy, keys map[c.PeerID]string, logf func(level, format string, args ...any)) (*mobilityRunner, error) {
	if len(policies) == 0 {
		return nil, nil
	}
	backend := &deviceMobilityBackend{dev: dev, keys: keys, gen: 1}
	controllers := make([]*coreruntime.MobilityController, 0, len(policies))
	for _, p := range policies {
		id := p.Peer
		hs := func(ctx context.Context, g c.Generation) (time.Time, error) { return backend.handshake(ctx, g, id) }
		m, err := coreruntime.NewMobilityController(backend, backend.gen, p, hs, func(f string, a ...any) { logf("WARN", f, a...) })
		if err != nil {
			return nil, err
		}
		m.SetReceiveCounter(func(ctx context.Context, g c.Generation) (uint64, error) { return backend.received(ctx, g, id) })
		controllers = append(controllers, m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &mobilityRunner{cancel: cancel, mode: modeName(policies[0].Mode), controllers: controllers}
	for _, p := range policies {
		r.peers = append(r.peers, p.Peer)
	}
	for i, m := range controllers {
		r.wg.Add(1)
		go func(peer c.PeerID, m *coreruntime.MobilityController) {
			defer r.wg.Done()
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			last := m.Status()
			for {
				select {
				case <-ctx.Done():
					return
				case <-stopped:
					return
				case now := <-ticker.C:
					_ = m.Tick(ctx, now)
					s := m.Status()
					if s.Switches != last.Switches {
						logf("INFO", "Chimera mobility: %s moved to candidate endpoint %s", peer, s.Current)
					}
					if s.Confirmed != last.Confirmed {
						logf("INFO", "Chimera mobility: %s endpoint confirmed by authenticated traffic", peer)
					}
					if s.Rollbacks != last.Rollbacks {
						logf("WARN", "Chimera mobility: %s endpoint not confirmed; rolled back", peer)
					}
					last = s
				}
			}
		}(policies[i].Peer, m)
	}
	logf("INFO", "Chimera mobility active: mode=%s peers=%d", modeName(policies[0].Mode), len(controllers))
	return r, nil
}

func modeName(m coreruntime.MobilityMode) string {
	for k, v := range mobilityModes {
		if v == m {
			return k
		}
	}
	return "off"
}

func (r *mobilityRunner) stop() {
	if r == nil {
		return
	}
	r.cancel()
	r.wg.Wait()
}

// peerTransferByKey returns a peer's cumulative received and sent bytes
// from a UAPI get response (zero when the peer is absent).
func peerTransferByKey(raw, key string) (rx, tx uint64) {
	in := false
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		if k == "public_key" && in {
			break
		}
		switch k {
		case "public_key":
			in = strings.EqualFold(v, key)
		case "rx_bytes":
			if in {
				rx, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if in {
				tx, _ = strconv.ParseUint(v, 10, 64)
			}
		}
	}
	return rx, tx
}
