// SPDX-License-Identifier: Apache-2.0

// Original Chimera integration glue. No upstream implementation copied.
package awgadapter

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"chimera.dev/awgadapter/configcompat/profilefields"
	"chimera.dev/pq"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// pqTunnel gives post-quantum renewal the three device operations it needs:
// set a peer's preshared key, start a handshake, read handshake times.
// Handshake times come from one configuration read, cached briefly, so a
// server with many peers reads the device once per check.
type pqTunnel struct {
	dev *awgdevice.Device

	mu      sync.Mutex
	readAt  time.Time
	byPeer  map[pq.Key]time.Time
	refresh time.Duration
}

func (t *pqTunnel) SetPSK(peer, psk pq.Key) error {
	return t.dev.IpcSet(fmt.Sprintf("public_key=%s\npreshared_key=%s\n", hex.EncodeToString(peer[:]), hex.EncodeToString(psk[:])))
}

func (t *pqTunnel) ForceHandshake(peer pq.Key) error {
	p := t.dev.LookupPeer(awgdevice.NoisePublicKey(peer))
	if p == nil {
		return errors.New("post-quantum: peer not found")
	}
	return p.SendHandshakeInitiation(false)
}

func (t *pqTunnel) LastHandshake(peer pq.Key) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byPeer == nil || time.Since(t.readAt) > t.refresh {
		raw, err := t.dev.IpcGet()
		if err != nil {
			return time.Time{}
		}
		t.byPeer, t.readAt = peerHandshakeTimes(raw), time.Now()
	}
	return t.byPeer[peer]
}

// peerHandshakeTimes maps each peer's public key to its last handshake.
func peerHandshakeTimes(raw string) map[pq.Key]time.Time {
	out := map[pq.Key]time.Time{}
	var cur pq.Key
	var have bool
	var sec, nsec int64
	flush := func() {
		if have && sec > 0 {
			out[cur] = time.Unix(sec, nsec)
		}
	}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			key, err := hexKey(v)
			cur, have, sec, nsec = key, err == nil, 0, 0
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	flush()
	return out
}

func hexKey(v string) (pq.Key, error) {
	var k pq.Key
	raw, err := hex.DecodeString(v)
	if err != nil || len(raw) != pq.KeySize {
		return k, errors.New("invalid key")
	}
	copy(k[:], raw)
	return k, nil
}

// publicFromPrivate derives a static public key from a hex private key.
func publicFromPrivate(private string) (pq.Key, error) {
	raw, err := hex.DecodeString(private)
	if err != nil {
		return pq.Key{}, err
	}
	defer clear(raw)
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return pq.Key{}, err
	}
	var k pq.Key
	copy(k[:], priv.PublicKey().Bytes())
	return k, nil
}

// pqSession is a running post-quantum renewal: a client renewing its one
// peer, or a server answering every peer that has a preshared key.
type pqSession struct {
	cancel context.CancelFunc
	wg     sync.WaitGroup
	conn   net.Conn
	client *pq.Client
	server *pq.Server
	peers  int
}

type pqPeer struct {
	key    pq.Key
	base   pq.Key
	routes []netip.Prefix
}

// pqPlan reads the post-quantum settings of a profile.
type pqPlan struct {
	server  bool
	local   pq.Key
	control netip.AddrPort
	peers   []pqPeer
	dial    func(netip.AddrPort) (net.Conn, error) // the client's way to the server; nil: the system's
}

func newPQPlan(cfg Config) (*pqPlan, error) {
	if !cfg.Interface.ChimeraPQ {
		return nil, nil
	}
	control, err := netip.ParseAddrPort(cfg.Interface.PQ.Control)
	if err != nil {
		return nil, err
	}
	local, err := publicFromPrivate(cfg.Interface.PrivateKey)
	if err != nil {
		return nil, err
	}
	p := &pqPlan{server: !profilefields.PQClient(cfg.Peers), local: local, control: control}
	for _, peer := range cfg.Peers {
		if peer.PresharedKey == "" {
			continue
		}
		key, err := hexKey(peer.PublicKey)
		if err != nil {
			return nil, err
		}
		base, err := hexKey(peer.PresharedKey)
		if err != nil {
			return nil, err
		}
		p.peers = append(p.peers, pqPeer{key: key, base: base, routes: peer.AllowedIPs})
	}
	if len(p.peers) == 0 {
		return nil, errors.New("post-quantum renewal needs a peer with a preshared key")
	}
	return p, nil
}

// restore installs each peer's newest agreed key before the device starts,
// so a restart resumes where the last session left off.
func (p *pqPlan) restore(dev *awgdevice.Device, store *pqStore) ([]pq.Keyring, error) {
	t := &pqTunnel{dev: dev}
	rings := make([]pq.Keyring, len(p.peers))
	for i, peer := range p.peers {
		rings[i] = store.load(p.local, peer.key, peer.base)
		if rings[i].Current != peer.base {
			if err := t.SetPSK(peer.key, rings[i].Current); err != nil {
				return nil, err
			}
		}
	}
	return rings, nil
}

func (p *pqPlan) start(dev *awgdevice.Device, store *pqStore, rings []pq.Keyring, logf func(string, string, ...any)) (*pqSession, error) {
	tun := &pqTunnel{dev: dev, refresh: 500 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	s := &pqSession{cancel: cancel, peers: len(p.peers)}
	info := func(format string, args ...any) { logf("INFO", format, args...) }
	if p.server {
		conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(p.control))
		if err != nil {
			cancel()
			return nil, fmt.Errorf("post-quantum exchange address %s: %w", p.control, err)
		}
		s.conn = conn
		s.server = &pq.Server{Tunnel: tun, Local: p.local, Log: info,
			Save: func(remote pq.Key, k pq.Keyring) { store.save(p.local, remote, k) }}
		keep := make([]pq.Key, len(p.peers))
		for i, peer := range p.peers {
			s.server.AddPeer(peer.key, rings[i])
			keep[i] = peer.key
		}
		store.retain(p.local, keep)
		s.wg.Add(2)
		go func() {
			defer s.wg.Done()
			s.serve(p, conn)
		}()
		go func() {
			defer s.wg.Done()
			tick := time.NewTicker(2 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-tick.C:
					s.server.Tick(now)
				}
			}
		}()
		return s, nil
	}
	dial := p.dial
	if dial == nil {
		dial = func(to netip.AddrPort) (net.Conn, error) {
			return net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to))
		}
	}
	conn, err := dial(p.control)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("post-quantum exchange address %s: %w", p.control, err)
	}
	s.conn = conn
	peer := p.peers[0]
	s.client = &pq.Client{Tunnel: tun, Local: p.local, Remote: peer.key, Ring: rings[0], Log: info,
		Send: func(m []byte) error { _, err := conn.Write(m); return err },
		Save: func(k pq.Keyring) { store.save(p.local, peer.key, k) }}
	recv := make(chan []byte, 4)
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, pq.MaxMessageSize+1)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				// The tunnel can refuse sends while it reconnects;
				// keep listening.
				time.Sleep(200 * time.Millisecond)
				continue
			}
			select {
			case recv <- append([]byte(nil), buf[:n]...):
			default:
			}
		}
	}()
	go func() {
		defer s.wg.Done()
		s.client.Run(ctx, recv)
	}()
	return s, nil
}

// serve answers exchanges. The tunnel binds each inner source address to
// exactly one peer, so the sender is the peer whose routes hold it.
func (s *pqSession) serve(p *pqPlan, conn *net.UDPConn) {
	buf := make([]byte, pq.MaxMessageSize+1)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		src := from.Addr().Unmap()
		var remote pq.Key
		found := false
		for _, peer := range p.peers {
			for _, r := range peer.routes {
				if r.Contains(src) {
					remote, found = peer.key, true
				}
			}
		}
		if !found {
			continue
		}
		reply, err := s.server.Handle(remote, buf[:n])
		if err == nil && reply != nil {
			_, _ = conn.WriteToUDPAddrPort(reply, from)
		}
	}
}

func (s *pqSession) stop() {
	if s == nil {
		return
	}
	s.cancel()
	_ = s.conn.Close()
	s.wg.Wait()
}

// status reports renewal for display; it never contains key material.
func (s *pqSession) status() pq.Status {
	if s == nil {
		return pq.Status{}
	}
	if s.client != nil {
		return s.client.Status()
	}
	return pq.Status{State: "active"}
}
