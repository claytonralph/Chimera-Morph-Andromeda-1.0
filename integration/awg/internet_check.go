// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

// internetCheck answers what a working tunnel does not: does the server pass
// the device's traffic on to the internet? A firewall on the server can refuse
// that while everything between the device and the server is fine, and then
// the app would say "connected" and no website would open.
//
// Everything it sends goes through the tunnel: a name lookup at the profile's
// VPN DNS and one TCP connection, opened and closed without any data, to a
// public resolver.
type internetCheck struct {
	cancel context.CancelFunc
	done   chan struct{}
	state  atomic.Value // string
}

const (
	internetChecking = "checking"
	internetOK       = "ok"
	internetBlocked  = "blocked" // the server answers, the internet does not
	internetNoDNS    = "no_dns"  // the internet answers, names do not resolve

	internetRetry   = 5 * time.Second
	internetSuspect = time.Minute
	internetAgain   = 10 * time.Minute
	internetTimeout = 5 * time.Second
)

// internetTargets are run by different companies, so one outage or one
// blocked address does not look like a missing internet.
var internetTargets = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}

// internetProbes are the three questions; tests replace them.
type internetProbes struct {
	server   func(context.Context) bool // the server's own tunnel address answers
	internet func(context.Context) bool
	names    func(context.Context) bool
	packets  func() (in, out uint64)
}

func startInternetCheck(p internetProbes, logf func(string, string, ...any)) *internetCheck {
	ctx, cancel := context.WithCancel(context.Background())
	c := &internetCheck{cancel: cancel, done: make(chan struct{})}
	c.state.Store(internetChecking)
	go c.run(ctx, p, logf)
	return c
}

func (c *internetCheck) stop() {
	if c == nil {
		return
	}
	c.cancel()
	<-c.done
}

func (c *internetCheck) current() string {
	if c == nil {
		return ""
	}
	return c.state.Load().(string)
}

func (c *internetCheck) run(ctx context.Context, p internetProbes, logf func(string, string, ...any)) {
	defer close(c.done)
	tick := time.NewTicker(internetRetry)
	defer tick.Stop()
	var asked time.Time
	var again time.Duration
	last, repeated := "", 0
	in, out := p.packets()
	for {
		nextIn, nextOut := p.packets()
		// Questions without answers: someone tries to browse and nothing
		// comes back. Do not wait for the next regular look.
		silent := nextOut-out >= nextIn-in+3
		in, out = nextIn, nextOut
		if since := time.Since(asked); since >= again || silent && since >= internetSuspect {
			got := p.ask(ctx)
			if ctx.Err() != nil {
				return
			}
			asked = time.Now()
			if got == last {
				repeated++
			} else {
				last, repeated = got, 1
			}
			again = internetRetry
			if got == internetOK {
				again = internetAgain + time.Duration(rand.Int64N(int64(internetAgain/2)))
			} else if repeated > 12 {
				again = 6 * internetRetry
			}
			// One bad answer can be a lost packet or a tunnel that is just
			// moving; an unreachable server says nothing about the internet.
			if old := c.current(); got != internetChecking && got != old && (got == internetOK || repeated >= 2) {
				c.state.Store(got)
				switch got {
				case internetOK:
					logf("INFO", "The server passes traffic on to the internet.")
				case internetBlocked:
					logf("ERROR", "Connected, but the server does not pass traffic on to the internet. On the server, run: sudo bash chimera-setup.sh check")
				case internetNoDNS:
					logf("ERROR", "Connected, but the server cannot look up website names. On the server, run: sudo bash chimera-setup.sh check")
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (p internetProbes) ask(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, internetTimeout)
	defer cancel()
	server, names := make(chan bool, 1), make(chan bool, 1)
	go func() { server <- p.server(ctx) }()
	go func() { names <- p.names(ctx) }()
	online, reached, named := p.internet(ctx), <-server, <-names
	switch {
	case online && named:
		return internetOK
	case online:
		return internetNoDNS
	case reached:
		return internetBlocked
	}
	return internetChecking
}

// newInternetProbes asks through the tunnel, for a full-tunnel profile whose
// VPN DNS is the server itself. Other profiles are not judged.
func newInternetProbes(cfg Config, packets func() (in, out uint64)) (internetProbes, bool) {
	server := autopilotProbeTarget(cfg)
	if !server.IsValid() || len(cfg.Interface.DNS) == 0 || cfg.Interface.DNS[0] != server {
		return internetProbes{}, false
	}
	dns := netip.AddrPortFrom(server, 53).String()
	return internetProbes{
		packets: packets,
		server: func(ctx context.Context) bool {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", dns)
			if err == nil {
				conn.Close()
			}
			return err == nil || errors.Is(err, syscall.ECONNREFUSED)
		},
		internet: func(ctx context.Context) bool { return anyAnswers(ctx, internetTargets) },
		names: func(ctx context.Context) bool {
			r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, dns)
			}}
			found, err := r.LookupNetIP(ctx, "ip4", "one.one.one.one.")
			return err == nil && len(found) > 0
		},
	}, true
}

// anyAnswers opens a connection to each target in turn, a moment apart, and
// stops at the first one that is accepted.
func anyAnswers(ctx context.Context, targets []string) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan bool, len(targets))
	for i, target := range targets {
		go func() {
			select {
			case <-ctx.Done():
				results <- false
				return
			case <-time.After(time.Duration(i) * 700 * time.Millisecond):
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", target)
			if err == nil {
				conn.Close()
			}
			results <- err == nil
		}()
	}
	for range targets {
		if <-results {
			return true
		}
	}
	return false
}
