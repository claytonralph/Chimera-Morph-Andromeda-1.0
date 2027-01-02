// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"chimera.dev/pq"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// Two servers in a row. The session is the ordinary one to the first server,
// with its transports, kill switch and key renewal. Between it and the
// system's tunnel sits a second encrypted device (tunnelInTunnel): what the
// computer sends is encrypted for the second server first, and that is what
// the first server passes on. The first server knows this device and sees only
// the second server's address; the second sees the websites and only the first
// server's address. Neither needs to know of the arrangement.

const secondServerMark = "# chimera-second-server: "

// WithSecondServer puts the profile of a second server into the first one's.
// An empty second takes out what a profile may already say about one.
func WithSecondServer(first, second string) string {
	if second == "" {
		first, _, _ = strings.Cut(first, secondServerMark)
		return first
	}
	return strings.TrimRight(first, "\n") + "\n" + secondServerMark + base64.StdEncoding.EncodeToString([]byte(second)) + "\n"
}

// splitSecondServer is the opposite; second is empty without one.
func splitSecondServer(text string) (first, second string, err error) {
	before, after, found := strings.Cut(text, secondServerMark)
	if !found {
		return text, "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(after))
	if err != nil || len(raw) == 0 {
		return "", "", errors.New("the profile of the second server cannot be read")
	}
	return before, string(raw), nil
}

// secondServerPlan is what both profiles together ask for.
type secondServerPlan struct {
	cfg       Config // of the second server
	local     netip.Addr
	first     netip.Addr // the first server's own tunnel address
	firstMTU  int
	endpoints []netip.AddrPort
}

const (
	hopHeaders   = 28 + 32 // IPv4 and UDP; the encrypted packet's header and tag
	hopSmallest  = 1280    // IPv6 needs it
	hopDefaultMT = 1420
)

func planSecondServer(first, second Config) (*secondServerPlan, error) {
	p := &secondServerPlan{cfg: second, firstMTU: first.Interface.MTU, first: autopilotProbeTarget(first)}
	if p.firstMTU <= 0 {
		p.firstMTU = hopDefaultMT
	}
	if !fullTunnelRequested(first) || !fullTunnelRequested(second) || len(first.Peers) != 1 || len(second.Peers) != 1 || profileAutopilotServer(first) || profileAutopilotServer(second) {
		return nil, errors.New("two servers in a row need profiles that send all traffic through the VPN")
	}
	if strings.EqualFold(first.Peers[0].PublicKey, second.Peers[0].PublicKey) {
		return nil, errors.New("the first and the second server are the same one")
	}
	for _, a := range first.Interface.Addresses {
		if a.Addr().Is4() {
			p.local = a.Addr()
			break
		}
	}
	for _, e := range append([]string{second.Peers[0].Endpoint}, second.Peers[0].EndpointPool...) {
		if a, err := netip.ParseAddrPort(strings.TrimSpace(e)); err == nil && a.Addr().Unmap().Is4() && a.Port() != 0 {
			p.endpoints = append(p.endpoints, netip.AddrPortFrom(a.Addr().Unmap(), a.Port()))
		}
	}
	if !p.local.IsValid() || !p.first.Is4() || len(p.endpoints) == 0 {
		return nil, errors.New("two servers in a row need servers with IPv4 addresses")
	}
	return p, nil
}

// system is the profile for the computer's side: the connection to the first
// server, with the addresses, names and routes that the second gives out.
func (p *secondServerPlan) system(first Config) Config {
	room := p.firstMTU - hopHeaders - p.largestPadding()
	mtu := p.cfg.Interface.MTU
	if mtu <= 0 || mtu > room {
		mtu = room
	}
	first.Interface.MTU = max(mtu, hopSmallest)
	first.Interface.Addresses, first.Interface.DNS = p.cfg.Interface.Addresses, p.cfg.Interface.DNS
	first.Peers = slices.Clone(first.Peers)
	first.Peers[0].AllowedIPs = p.cfg.Peers[0].AllowedIPs
	return first
}

// roomForTCP is the largest TCP packet that the second server can answer with
// so that it passes the first tunnel in one piece, whatever is added to it.
func (p *secondServerPlan) roomForTCP() int {
	return max(p.firstMTU-hopHeaders-p.largestPadding()-int(p.cfg.Interface.ChimeraMaxPadding), 576) &^ 15
}

// largestPadding is what AmneziaWG may put in front of a data packet.
func (p *secondServerPlan) largestPadding() int {
	for line := range strings.Lines(p.cfg.UAPI) {
		if v, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(line)), "s4="); ok {
			_, most, ranged := strings.Cut(v, "-")
			if !ranged {
				most = v
			}
			if n, err := strconv.Atoi(strings.TrimSpace(most)); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

// secondServer is the running second tunnel.
type secondServer struct {
	plan    *secondServerPlan
	inside  *tunnelInTunnel
	dev     *awgdevice.Device
	core    *coreTun
	pqPlan  *pqPlan
	rings   []pq.Keyring
	pq      *pqSession
	started time.Time
	once    sync.Once
	err     error
}

// open builds the second device on the system's tunnel. The result takes the
// system tunnel's place for the first one, and owns it.
func (p *secondServerPlan) open(system awgtun.Device, store *pqStore, logf func(string, string, ...any)) (*secondServer, error) {
	s := &secondServer{plan: p}
	core, err := newCoreTun(smallerTCP{Device: system, room: p.roomForTCP()}, p.cfg)
	if err != nil {
		return nil, errors.Join(err, system.Close())
	}
	s.core = core
	s.inside = newTunnelInTunnel(system, p, s.close)
	s.dev = awgdevice.NewDevice(core, &hopBind{t: s.inside}, &awgdevice.Logger{
		Verbosef: func(format string, args ...any) {},
		Errorf: func(format string, args ...any) {
			core.observeBackendError(format)
			logf("ERROR", "Second server: "+format, args...)
		},
	})
	connectHiding(s.dev, core, false)
	fail := func(what string, err error) (*secondServer, error) {
		return nil, errors.Join(fmt.Errorf("second server: %s: %w", what, err), s.inside.Close())
	}
	if err := s.dev.IpcSet(p.cfg.UAPI); err != nil {
		return fail("configuration", errors.New(redactBackendLog(err.Error())))
	}
	if s.pqPlan, err = newPQPlan(p.cfg); err != nil {
		return fail("post-quantum settings", err)
	}
	if s.pqPlan != nil {
		if s.rings, err = s.pqPlan.restore(s.dev, store); err != nil {
			return fail("post-quantum key", errors.New("not restored"))
		}
	}
	return s, nil
}

// start begins once the first tunnel and the system's network are set up.
func (s *secondServer) start(store *pqStore, logf func(string, string, ...any)) error {
	if err := s.dev.Up(); err != nil {
		return fmt.Errorf("second server: %w", err)
	}
	s.started = time.Now()
	s.inside.keepTrying()
	go s.greet()
	if s.pqPlan != nil {
		session, err := s.pqPlan.start(s.dev, store, s.rings, logf)
		if err != nil {
			return fmt.Errorf("second server: post-quantum key renewal: %w", err)
		}
		s.pq = session
	}
	logf("INFO", "Two servers in a row: websites see the second server, which sees only the first")
	return nil
}

// greet repeats the first handshake sooner than the device would. The one it
// sends at the start is often lost, as the way to the first server is only
// just opening. The pauses grow, so that an answer from far away is in time.
func (s *secondServer) greet() {
	for pause := 500 * time.Millisecond; pause < 5*time.Second; pause += pause / 2 {
		select {
		case <-s.inside.done:
			return
		case <-time.After(pause):
		}
		if s.inside.lastHere.Load() != 0 {
			return
		}
		if p := devicePeer(s.dev, s.plan.cfg.Peers[0].PublicKey); p != nil {
			_ = p.ChimeraHandshakeNow()
		}
	}
}

func (s *secondServer) stopRenewal() {
	if s != nil {
		s.pq.stop()
		s.pq = nil
	}
}

func (s *secondServer) close() error {
	s.once.Do(func() { s.err = closeOwnedDevice(s.dev, s.core) })
	return s.err
}

// addTo says "connected" only when both servers answer.
func (s *secondServer) addTo(st Status, now time.Time) Status {
	if s == nil {
		return st
	}
	st.SecondServer = "waiting"
	state := "second_server_waiting"
	if raw, err := s.dev.IpcGet(); err == nil {
		switch own := applyHandshakeStatus(Status{}, raw, s.started, now, true); {
		case own.Connected:
			st.SecondServer = "connected"
		case own.ConnectionState != "awaiting_handshake":
			state = "second_server_silent"
		}
	}
	if q := s.pq.status(); s.pq != nil && st.ContinuousPQ == "active" && q.State != "active" {
		st.ContinuousPQ = q.State
	}
	if st.Connected && st.SecondServer != "connected" {
		st.Connected = false
		st.ConnectionState = state
		st.StatusHint = "Connected to the first server; the second one has not answered yet."
	}
	return st
}

func (s *secondServer) network() *tunnelInTunnel {
	if s == nil {
		return nil
	}
	return s.inside
}
