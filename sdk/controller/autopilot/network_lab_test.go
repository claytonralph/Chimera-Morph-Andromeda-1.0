// SPDX-License-Identifier: Apache-2.0

package autopilot

import (
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/intelligence"
)

// The network lab scores Autopilot: it runs the real decision code against
// simulated networks and measures how long the user is without a working
// connection. Every scenario has a limit, so a change that makes Autopilot
// slower or more forgetful fails here.
//
// Costs follow the real client: one look every 2 s, a race of up to 9 s when
// nothing connects, a more preferred transport gets a short grace period.

// lane is one way to the server: a transport, or a port of direct UDP.
type lane struct {
	rung string
	port int // direct UDP: 0 is the main port
}

type labNet struct {
	b       *Brain
	t0, now time.Time
	cur     lane
	works   func(l lane, t time.Duration) bool
	tcp     func(t time.Duration) string // the server's TLS port, as a plain TCP check sees it
	rx      uint64
	hs      time.Time
	diag    *intelligence.Diagnosis
	standby []CarrierCheck
	dark    time.Duration // time without a working connection
	seen    func(t time.Duration, healthy bool)
}

const labPorts = 3

func newLab(t *testing.T, mem Memory, network string, works func(lane, time.Duration) bool) *labNet {
	t.Helper()
	b, err := New(LadderOrder[:4], Config{DirectEndpoints: labPorts, Rand: func() float64 { return 0.5 }}, mem, network)
	if err != nil {
		t.Fatal(err)
	}
	l := &labNet{b: b, t0: time.Unix(1_800_000_000, 0), works: works}
	l.now = l.t0
	l.tcp = func(t time.Duration) string {
		if l.works(lane{rung: RungTLS}, t) {
			return "open"
		}
		return "timeout"
	}
	return l
}

func (l *labNet) at() time.Duration { return l.now.Sub(l.t0) }

func (l *labNet) up() bool { return l.cur.rung != "" && l.works(l.cur, l.at()) }

// pass lets time go by, counting the part without a connection.
func (l *labNet) pass(d time.Duration) {
	l.now = l.now.Add(d)
	if !l.up() {
		l.dark += d
	}
}

func (l *labNet) apply(d Decision) {
	for {
		if d.Diagnose {
			l.diag = &intelligence.Diagnosis{LocalNetwork: true, ServerTCP: l.tcp(l.at())}
		}
		if d.Standby != "" {
			l.standby = append(l.standby, CarrierCheck{Rung: d.Standby, Connected: l.works(lane{rung: d.Standby}, l.at()), Err: "timeout"})
		}
		if !d.Switch {
			return
		}
		if len(d.Race) > 0 {
			d = l.race(d)
			continue
		}
		switch {
		case d.To != RungDirect:
			l.cur = lane{rung: d.To}
		case d.Rotate:
			l.cur = lane{RungDirect, (l.cur.port + 1) % labPorts}
		default:
			l.cur = lane{rung: RungDirect}
		}
		l.b.Activated(l.now)
		return
	}
}

func (l *labNet) race(d Decision) Decision {
	was := l.cur
	l.cur = lane{}
	winner, first := "", true
	if d.WithDirect {
		// Direct UDP keeps trying on the server's next port; the tunnel's own
		// handshake is repeated every few seconds.
		spare := lane{RungDirect, (was.port + 1) % labPorts}
		if l.works(spare, l.at()) {
			l.pass(1500 * time.Millisecond)
			next := l.b.RaceResult(l.now, RungDirect, nil)
			l.cur = spare
			l.b.Activated(l.now)
			return next
		}
		l.cur = lane{}
		first = false
	}
	var checks []CarrierCheck
	for _, r := range d.Race {
		ok := l.works(lane{rung: r}, l.at())
		checks = append(checks, CarrierCheck{Rung: r, Connected: ok, Err: "timeout"})
		if ok && winner == "" {
			winner = r
		} else if winner == "" {
			first = false
		}
	}
	switch {
	case winner == "":
		l.pass(9 * time.Second)
	case first:
		l.pass(500 * time.Millisecond)
	default:
		l.pass(1700 * time.Millisecond)
	}
	next := l.b.RaceResult(l.now, winner, checks)
	if winner != "" {
		l.cur = lane{rung: winner}
		l.b.Activated(l.now)
	} else if d.WithDirect {
		l.cur = lane{RungDirect, (was.port + 1) % labPorts}
	}
	return next
}

func (l *labNet) run(d time.Duration) {
	if l.cur.rung == "" {
		l.apply(l.b.Start(l.now))
	}
	for end := l.now.Add(d); l.now.Before(end); {
		l.pass(2 * time.Second)
		up := l.up()
		if up {
			l.rx++
			l.hs = l.now
		}
		o := Observation{Now: l.now, LastHandshake: l.hs, Received: l.rx, TransportUp: true, Diagnosis: l.diag, Standby: l.standby,
			Probes: []Probe{{RTT: 40 * time.Millisecond, Lost: !up}}}
		l.diag, l.standby = nil, nil
		l.apply(l.b.Observe(o))
		if l.seen != nil {
			l.seen(l.at(), l.b.healthy)
		}
	}
}

// firstHealthy runs until Autopilot reports a working connection.
func (l *labNet) firstHealthy(after, limit time.Duration) time.Duration {
	found := time.Duration(-1)
	l.seen = func(t time.Duration, healthy bool) {
		if healthy && l.up() && t > after && found < 0 {
			found = t - after
		}
	}
	for found < 0 && l.at() < after+limit {
		l.run(2 * time.Second)
	}
	l.seen = nil
	return found
}

func openNet(lane, time.Duration) bool        { return true }
func noPlainVPN(l lane, _ time.Duration) bool { return l.rung != RungDirect }
func noUDP(l lane, _ time.Duration) bool      { return l.rung == RungTLS }
func mainPortOnly(l lane, _ time.Duration) bool {
	return l != lane{rung: RungDirect}
}

func score(t *testing.T, what string, got, limit time.Duration) {
	t.Helper()
	t.Logf("%-62s %6s  (limit %s)", what, got, limit)
	if got < 0 || got > limit {
		t.Errorf("%s: %s, limit %s", what, got, limit)
	}
}

func TestLabFirstConnection(t *testing.T) {
	for _, c := range []struct {
		name  string
		works func(lane, time.Duration) bool
		limit time.Duration
	}{
		{"first connection, open network", openNet, 4 * time.Second},
		{"first connection, usual VPN port blocked", mainPortOnly, 10 * time.Second},
		{"first connection, plain VPN blocked", noPlainVPN, 10 * time.Second},
		{"first connection, all UDP blocked", noUDP, 10 * time.Second},
	} {
		score(t, c.name, newLab(t, nil, "", c.works).firstHealthy(0, 5*time.Minute), c.limit)
	}
}

func TestLabShortVisitIsRemembered(t *testing.T) {
	mem := memMap{}
	newLab(t, mem, "cafe", noUDP).run(80 * time.Second)
	score(t, "second visit after 80 s on a network that blocks UDP", newLab(t, mem, "cafe", noUDP).firstHealthy(0, 5*time.Minute), 4*time.Second)
}

func TestLabBlockedWhileConnected(t *testing.T) {
	cut := 5 * time.Minute
	for _, c := range []struct {
		name  string
		after func(lane, time.Duration) bool
		limit time.Duration
	}{
		{"plain VPN blocked while connected", noPlainVPN, 20 * time.Second},
		{"all UDP blocked while connected", noUDP, 20 * time.Second},
		{"usual VPN port blocked while connected", mainPortOnly, 20 * time.Second},
	} {
		l := newLab(t, nil, "", func(x lane, at time.Duration) bool { return at < cut || c.after(x, at) })
		l.run(cut)
		score(t, c.name, l.firstHealthy(cut+4*time.Second, 5*time.Minute)+4*time.Second, c.limit)
	}
}

// Hours on a network that keeps blocking UDP: the regular attempts to get
// back to a cheaper transport must not keep interrupting the user.
func TestLabInterruptionsOnABlockedNetwork(t *testing.T) {
	l := newLab(t, nil, "", noUDP)
	l.run(2 * time.Minute)
	l.dark = 0
	l.run(4 * time.Hour)
	score(t, "interrupted during 4 h on a network that blocks UDP", l.dark, 90*time.Second)
}

// The server restarts; the network never blocked anything.
func TestLabServerOutageIsNotBlamedOnTheNetwork(t *testing.T) {
	mem := memMap{}
	from, to := 5*time.Minute, 8*time.Minute
	works := func(_ lane, at time.Duration) bool { return at < from || at > to }
	l := newLab(t, mem, "home", works)
	l.tcp = func(at time.Duration) string {
		if works(lane{}, at) {
			return "open"
		}
		return "refused"
	}
	l.run(from + 30*time.Second)
	score(t, "reconnected after the server came back", l.firstHealthy(to, 5*time.Minute), 30*time.Second)
	l.run(20 * time.Minute)
	if l.cur.rung != RungDirect {
		t.Errorf("after the outage: on %s, want direct", l.cur.rung)
	}
	b, _ := New(LadderOrder[:4], Config{DirectEndpoints: labPorts}, mem, "home")
	if to := b.Start(l.now).To; to != RungDirect {
		t.Errorf("next start after a server outage: on %s, want direct", to)
	}
}

// Weak Wi-Fi that loses packets is neither cut nor throttled: switching
// transports only adds interruptions.
func TestLabWeakWiFiIsLeftAlone(t *testing.T) {
	for _, percent := range []uint32{6, 10} {
		l := newLab(t, nil, "", openNet)
		l.run(2 * time.Minute)
		seed, switches := uint32(7), l.b.switches
		for i := 0; i < 30*1800; i++ { // thirty hours with nothing else going on
			l.now = l.now.Add(2 * time.Second)
			seed = seed*1664525 + 1013904223
			lost := seed>>16%100 < percent
			if !lost {
				l.rx++
			}
			l.apply(l.b.Observe(Observation{Now: l.now, LastHandshake: l.now, Received: l.rx, TransportUp: true, Probes: []Probe{{RTT: 40 * time.Millisecond, Lost: lost}}}))
		}
		n := l.b.switches - switches
		t.Logf("%d%% of packets lost for 30 h: %d switches (limit 6)", percent, n)
		if n > 6 {
			t.Errorf("%d%% loss: %d switches in 30 h", percent, n)
		}
	}
}

// From home to a cafe that blocks UDP and back, without turning it off.
func TestLabMovingBetweenNetworks(t *testing.T) {
	mem := memMap{}
	where := "home"
	l := newLab(t, mem, where, func(x lane, at time.Duration) bool { return where == "home" || x.rung == RungTLS })
	move := func(to string) {
		where = to
		l.now = l.now.Add(4 * time.Second) // noticing takes two looks
		l.apply(l.b.NetworkChanged(l.now, mem, to))
	}
	l.run(5 * time.Minute)
	move("cafe")
	score(t, "connected after moving to a network that blocks UDP", l.firstHealthy(l.at(), time.Minute), 10*time.Second)
	l.run(30 * time.Second)
	move("home")
	score(t, "connected after moving back home", l.firstHealthy(l.at(), time.Minute), 4*time.Second)
	if l.cur.rung != RungDirect {
		t.Errorf("at home on %v, want direct", l.cur)
	}
	move("cafe")
	score(t, "connected on the second visit", l.firstHealthy(l.at(), time.Minute), 4*time.Second)
	l.b.Close()
	for net, want := range map[string]string{"home": RungDirect, "cafe": RungTLS} {
		b, _ := New(LadderOrder[:4], Config{}, mem, net)
		if got := b.Start(l.now).To; got != want {
			t.Errorf("next start at %s: on %s, want %s", net, got, want)
		}
	}
}

// Turning Chimera off while the server is away must not save the outage as
// something the network does.
func TestLabStoppingDuringAnOutageKeepsTheMemory(t *testing.T) {
	mem := memMap{}
	l := newLab(t, mem, "home", func(_ lane, at time.Duration) bool { return at < 2*time.Minute })
	l.run(5 * time.Minute)
	l.b.Close()
	b, _ := New(LadderOrder[:4], Config{}, mem, "home")
	if to := b.Start(l.now).To; to != RungDirect {
		t.Errorf("next start on %s, want direct", to)
	}
}

// A network that used to block direct UDP and no longer does: once direct UDP
// has worked there again, the next start must not go by the old blocks.
func TestLabMemoryFollowsANetworkThatStoppedBlocking(t *testing.T) {
	mem := memMap{}
	for range 3 {
		newLab(t, mem, "home", noPlainVPN).run(2 * time.Minute)
	}
	for i := range 2 {
		l := newLab(t, mem, "home", openNet)
		l.run(15 * time.Minute) // finds direct UDP again on its own
		if l.cur.rung != RungDirect {
			t.Fatalf("session %d: on %v after 15 minutes, want direct", i, l.cur)
		}
		l.b.Close()
	}
	b, _ := New(LadderOrder[:4], Config{DirectEndpoints: labPorts}, mem, "home")
	if to := b.Start(time.Unix(1_800_000_000, 0)).To; to != RungDirect {
		t.Errorf("next start on %s, want direct", to)
	}
}

// The client moved the tunnel to a ready connection by itself: the brain has
// to go on from there, without going back to the dead transport.
func TestLabMovedToAReadyTunnel(t *testing.T) {
	mem := memMap{}
	blocked := false
	l := newLab(t, mem, "cafe", func(x lane, _ time.Duration) bool { return !blocked || x.rung == RungTLS })
	l.run(2 * time.Minute)
	if !l.b.Settled() || l.b.Starting() {
		t.Fatal("a working connection is not reported as settled")
	}
	blocked = true
	l.now = l.now.Add(3 * time.Second)
	l.b.Moved(l.now, RungTLS, false)
	l.cur = lane{rung: RungTLS}
	l.dark = 0
	l.run(9 * time.Minute)
	if l.cur.rung != RungTLS || l.dark != 0 {
		t.Errorf("after the move: on %v, %s without a connection", l.cur, l.dark)
	}
	l.b.Close()
	b, _ := New(LadderOrder[:4], Config{DirectEndpoints: labPorts}, mem, "cafe")
	if s := b.Status(l.now); len(s.Rungs) != 4 {
		t.Error("the model was damaged")
	}
}
