// SPDX-License-Identifier: Apache-2.0

package pq

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"time"
)

// Tunnel is what renewal needs from the tunnel device. Peers are named by
// their static public key.
type Tunnel interface {
	SetPSK(peer, psk Key) error
	ForceHandshake(peer Key) error
	LastHandshake(peer Key) time.Time
}

// Timing sets the renewal schedule. Zero fields take the defaults.
type Timing struct {
	FirstRenewal time.Duration // after the first handshake of a session
	Interval     time.Duration // between renewals
	Retry        time.Duration // after a renewal the server did not answer
	Retransmit   time.Duration // between sends of one message
	Attempts     int           // sends of one message before giving up
	Verify       time.Duration // wait for a handshake after a key change
	Stale        time.Duration // no handshake for this long: the tunnel is down
	ServerSlot   time.Duration // server: time per candidate key while recovering
	Tick         time.Duration // loop granularity
}

// DefaultTiming renews ten seconds into a session and every twenty minutes.
var DefaultTiming = Timing{
	FirstRenewal: 10 * time.Second,
	Interval:     20 * time.Minute,
	Retry:        time.Minute,
	Retransmit:   2 * time.Second,
	Attempts:     6,
	Verify:       15 * time.Second,
	Stale:        190 * time.Second, // past the tunnel's 180 s session limit
	ServerSlot:   60 * time.Second,
	Tick:         time.Second,
}

func (t Timing) withDefaults() Timing {
	d := DefaultTiming
	if t.FirstRenewal > 0 {
		d.FirstRenewal = t.FirstRenewal
	}
	if t.Interval > 0 {
		d.Interval = t.Interval
	}
	if t.Retry > 0 {
		d.Retry = t.Retry
	}
	if t.Retransmit > 0 {
		d.Retransmit = t.Retransmit
	}
	if t.Attempts > 0 {
		d.Attempts = t.Attempts
	}
	if t.Verify > 0 {
		d.Verify = t.Verify
	}
	if t.Stale > 0 {
		d.Stale = t.Stale
	}
	if t.ServerSlot > 0 {
		d.ServerSlot = t.ServerSlot
	}
	if t.Tick > 0 {
		d.Tick = t.Tick
	}
	return d
}

// Status describes renewal for display. It never contains key material.
type Status struct {
	State     string    // starting, active, renewing, recovering
	Renewals  uint64    // completed renewals for this tunnel, all sessions
	Session   uint64    // completed renewals in this session
	RenewedAt time.Time // last completed renewal
}

// Client renews the preshared key of a client's one peer.
type Client struct {
	Tunnel Tunnel
	Local  Key // this device's static public key
	Remote Key // the server's static public key
	Ring   Keyring
	Send   func([]byte) error
	Save   func(Keyring)
	Log    func(format string, args ...any)
	Rand   io.Reader
	Timing Timing

	mu     sync.Mutex
	status Status
}

type clientPhase int

const (
	phaseVerify clientPhase = iota
	phaseIdle
	phaseExchange
)

func (c *Client) logf(format string, args ...any) {
	if c.Log != nil {
		c.Log(format, args...)
	}
}

func (c *Client) setStatus(state string, session uint64) {
	c.mu.Lock()
	c.status = Status{State: state, Renewals: c.Ring.Renewals, Session: session, RenewedAt: c.Ring.RenewedAt}
	c.mu.Unlock()
}

// Status returns the current renewal state. Until Run has published one, the
// client is starting: Run is launched in its own goroutine, and a caller may
// ask before it is first scheduled.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.status
	if st.State == "" {
		st.State = "starting"
	}
	return st
}

// Run renews until ctx ends. The tunnel must already use Ring.Current.
// Messages from the server arrive on recv.
func (c *Client) Run(ctx context.Context, recv <-chan []byte) {
	t := c.Timing.withDefaults()
	rnd := c.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	installed := c.Ring.Current
	phase := phaseVerify
	since := time.Now()
	lastForce := since
	// The device started with Ring.Current installed, so any handshake it
	// has made, even before this loop started, used that key.
	var baseline time.Time
	var nextRenewal time.Time
	var ex *ClientExchange
	var sends int
	var lastSend time.Time
	var session uint64
	everConfirmed := false
	c.setStatus("starting", 0)

	install := func(k Key, now time.Time) {
		if err := c.Tunnel.SetPSK(c.Remote, k); err != nil {
			c.logf("post-quantum: key change failed: %v", err)
			return
		}
		installed = k
		baseline = c.Tunnel.LastHandshake(c.Remote)
		since, lastForce = now, now
		_ = c.Tunnel.ForceHandshake(c.Remote)
	}
	save := func() {
		if c.Save != nil {
			c.Save(c.Ring)
		}
	}
	finish := func(now time.Time, acked bool) {
		next := ex.NextKey()
		c.Ring.Advance(next, now)
		save()
		session++
		if acked {
			c.logf("post-quantum: key renewed (ML-KEM-768 + X25519), renewal %d", c.Ring.Renewals)
		} else {
			c.logf("post-quantum: server confirmation lost; trying the renewed key")
		}
		ex = nil
		phase = phaseVerify
		install(next, now)
		c.setStatus("renewing", session)
	}

	tick := time.NewTicker(t.Tick)
	defer tick.Stop()
	for {
		var msg []byte
		var now time.Time
		select {
		case <-ctx.Done():
			return
		case msg = <-recv:
			now = time.Now()
		case now = <-tick.C:
		}
		if msg != nil {
			if phase != phaseExchange || ex == nil {
				continue
			}
			kind, _, err := Peek(msg)
			if err != nil {
				continue
			}
			switch kind {
			case typeReply:
				confirm, err := ex.HandleReply(msg)
				if err != nil {
					continue
				}
				// From here on the server may have changed its key, and only
				// its answer tells. If this session ends first, the next one
				// starts with the new key and has the old one to go back to.
				if c.Save != nil {
					ahead := c.Ring
					ahead.Advance(ex.NextKey(), now)
					c.Save(ahead)
				}
				if err := c.Send(confirm); err == nil {
					sends, lastSend = 1, now
				}
			case typeAck:
				if ex.HandleAck(msg) == nil {
					finish(now, true)
				}
			}
			continue
		}
		hs := c.Tunnel.LastHandshake(c.Remote)
		switch phase {
		case phaseVerify:
			if hs.After(baseline) {
				if c.Ring.Adopt(installed) {
					save()
					c.logf("post-quantum: recovered with an earlier key")
				}
				phase = phaseIdle
				if !everConfirmed {
					nextRenewal = now.Add(t.FirstRenewal)
					everConfirmed = true
				} else if nextRenewal.Before(now) {
					nextRenewal = now.Add(t.Interval)
				}
				c.setStatus("active", session)
				continue
			}
			if now.Sub(since) < t.Verify {
				// The tunnel ignores a handshake request within a few
				// seconds of the last one; ask again until one completes.
				if now.Sub(lastForce) >= t.Verify/3 {
					lastForce = now
					_ = c.Tunnel.ForceHandshake(c.Remote)
				}
				continue
			}
			cands := c.Ring.Candidates()
			next := cands[0]
			for i, k := range cands {
				if k == installed {
					next = cands[(i+1)%len(cands)]
				}
			}
			if len(cands) > 1 {
				c.setStatus("recovering", session)
			}
			install(next, now)
		case phaseIdle:
			if !hs.IsZero() && now.Sub(hs) > t.Stale {
				phase = phaseVerify
				baseline, since, lastForce = hs, now, now
				_ = c.Tunnel.ForceHandshake(c.Remote)
				continue
			}
			if now.Before(nextRenewal) {
				continue
			}
			e, hello, err := StartExchange(rnd, c.Ring.Current, c.Local, c.Remote)
			if err != nil {
				nextRenewal = now.Add(t.Retry)
				continue
			}
			ex, phase, sends, lastSend = e, phaseExchange, 1, now
			nextRenewal = now.Add(t.Interval)
			_ = c.Send(hello)
		case phaseExchange:
			if now.Sub(lastSend) < t.Retransmit {
				continue
			}
			if sends >= t.Attempts {
				if ex.Confirmed() {
					finish(now, false)
				} else {
					c.logf("post-quantum: server did not answer; retrying later")
					ex, phase = nil, phaseIdle
					nextRenewal = now.Add(t.Retry)
				}
				continue
			}
			m := ex.Hello()
			if ex.Confirmed() {
				m = ex.Confirm()
			}
			_ = c.Send(m)
			sends++
			lastSend = now
		}
	}
}

// Server answers renewals for every peer of a server.
type Server struct {
	Tunnel Tunnel
	Local  Key // the server's static public key
	Save   func(remote Key, k Keyring)
	Log    func(format string, args ...any)
	Rand   io.Reader
	Timing Timing

	mu    sync.Mutex
	peers map[Key]*serverPeer
}

type serverPeer struct {
	ring      Keyring
	installed Key
	added     time.Time
	ex        *ServerExchange
	lastNonce [nonceSize]byte
	lastAck   []byte
	cycling   bool
	slotStart time.Time
}

// ErrUnknownPeer reports a message from a peer without a preshared key.
var ErrUnknownPeer = errors.New("post-quantum: peer has no preshared key")

// AddPeer registers a peer whose tunnel already uses ring.Current.
func (s *Server) AddPeer(remote Key, ring Keyring) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.peers == nil {
		s.peers = map[Key]*serverPeer{}
	}
	s.peers[remote] = &serverPeer{ring: ring, installed: ring.Current, added: time.Now()}
}

func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log(format, args...)
	}
}

func (s *Server) save(remote Key, p *serverPeer) {
	if s.Save != nil {
		s.Save(remote, p.ring)
	}
}

// Handle answers one message from a peer; nil means no answer.
func (s *Server) Handle(remote Key, msg []byte) ([]byte, error) {
	kind, nonce, err := Peek(msg)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[remote]
	if p == nil {
		return nil, ErrUnknownPeer
	}
	switch kind {
	case typeHello:
		if p.ex != nil && p.ex.Nonce() == nonce {
			return p.ex.Reply(), nil
		}
		if p.cycling {
			// A message through the tunnel proves a session with the
			// installed key; settle on it before renewing.
			p.cycling = false
			if p.ring.Adopt(p.installed) {
				s.save(remote, p)
			}
		}
		rnd := s.Rand
		if rnd == nil {
			rnd = rand.Reader
		}
		ex, reply, err := Respond(rnd, p.installed, remote, s.Local, msg)
		if err != nil {
			return nil, err
		}
		p.ex = ex
		return reply, nil
	case typeConfirm:
		if p.lastAck != nil && nonce == p.lastNonce {
			return p.lastAck, nil
		}
		if p.ex == nil {
			return nil, ErrNonce
		}
		ack, err := p.ex.HandleConfirm(msg)
		if err != nil {
			return nil, err
		}
		next := p.ex.NextKey()
		if err := s.Tunnel.SetPSK(remote, next); err != nil {
			return nil, err
		}
		p.installed = next
		p.ring.Advance(next, time.Now())
		s.save(remote, p)
		p.lastNonce, p.lastAck, p.ex = nonce, ack, nil
		s.logf("post-quantum: renewed a device key (renewal %d)", p.ring.Renewals)
		return ack, nil
	}
	return nil, ErrMalformed
}

// Tick recovers peers whose handshakes stopped: after Stale without a
// handshake the server tries each candidate key for ServerSlot, so a device
// that lost a renewal or its stored keys can reconnect. Call it every few
// seconds.
func (s *Server) Tick(now time.Time) {
	t := s.Timing.withDefaults()
	s.mu.Lock()
	defer s.mu.Unlock()
	for remote, p := range s.peers {
		hs := s.Tunnel.LastHandshake(remote)
		cands := p.ring.Candidates()
		if p.cycling {
			if hs.After(p.slotStart) {
				p.cycling = false
				if p.ring.Adopt(p.installed) {
					s.save(remote, p)
				}
				s.logf("post-quantum: a device reconnected with an earlier key")
				continue
			}
			if now.Sub(p.slotStart) < t.ServerSlot {
				continue
			}
		} else {
			ref := hs
			if ref.IsZero() || ref.Before(p.added) {
				ref = p.added
			}
			if len(cands) < 2 || now.Sub(ref) < t.Stale {
				continue
			}
		}
		next := cands[0]
		for i, k := range cands {
			if k == p.installed {
				next = cands[(i+1)%len(cands)]
			}
		}
		if err := s.Tunnel.SetPSK(remote, next); err != nil {
			continue
		}
		p.installed, p.cycling, p.slotStart, p.ex = next, true, now, nil
	}
}

// PeerStatus reports a peer's renewal state for display.
func (s *Server) PeerStatus(remote Key) (Status, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[remote]
	if p == nil {
		return Status{}, false
	}
	state := "active"
	if p.cycling {
		state = "recovering"
	}
	return Status{State: state, Renewals: p.ring.Renewals, RenewedAt: p.ring.RenewedAt}, true
}
