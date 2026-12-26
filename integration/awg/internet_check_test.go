// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestInternetCheckReadsTheServer(t *testing.T) {
	say := func(v bool) func(context.Context) bool { return func(context.Context) bool { return v } }
	for _, tc := range []struct {
		server, internet, names bool
		want                    string
	}{
		{true, true, true, internetOK},
		{false, true, true, internetOK}, // it answers through the tunnel, so it is there
		{true, true, false, internetNoDNS},
		{true, false, true, internetBlocked}, // names from the server's cache
		{true, false, false, internetBlocked},
		{false, false, false, internetChecking}, // no tunnel right now: no verdict
	} {
		p := internetProbes{server: say(tc.server), internet: say(tc.internet), names: say(tc.names)}
		if got := p.ask(t.Context()); got != tc.want {
			t.Errorf("%+v: %s", tc, got)
		}
	}
}

func TestInternetCheckNoticesAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var online atomic.Bool
		var asked, out atomic.Uint64
		online.Store(true)
		p := internetProbes{
			server:   func(context.Context) bool { return true },
			internet: func(context.Context) bool { asked.Add(1); return online.Load() },
			names:    func(context.Context) bool { return true },
			packets:  func() (uint64, uint64) { return 0, out.Load() },
		}
		c := startInternetCheck(p, func(string, string, ...any) {})
		defer c.stop()
		time.Sleep(time.Second)
		if c.current() != internetOK {
			t.Fatal(c.current())
		}
		time.Sleep(9 * time.Minute)
		synctest.Wait()
		if n := asked.Load(); n != 1 {
			t.Fatalf("asked %d times while all was well", n)
		}
		// Browsing without answers brings the next look forward.
		online.Store(false)
		out.Add(10)
		time.Sleep(11 * time.Second)
		synctest.Wait()
		if c.current() != internetBlocked {
			t.Fatal(c.current())
		}
		online.Store(true)
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if c.current() != internetOK {
			t.Fatal(c.current())
		}
	})
}

func TestInternetCheckNeedsTwoBadAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := internetProbes{
			server:   func(context.Context) bool { return true },
			internet: func(context.Context) bool { return false },
			names:    func(context.Context) bool { return true },
			packets:  func() (uint64, uint64) { return 0, 0 },
		}
		c := startInternetCheck(p, func(string, string, ...any) {})
		defer c.stop()
		time.Sleep(time.Second)
		if c.current() != internetChecking {
			t.Fatalf("one lost packet: %s", c.current())
		}
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if c.current() != internetBlocked {
			t.Fatal(c.current())
		}
	})
}

func TestAnyAnswersNeedsOnlyOne(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := closed.Addr().String()
	closed.Close()
	if !anyAnswers(t.Context(), []string{gone, l.Addr().String()}) || anyAnswers(t.Context(), []string{gone}) {
		t.Fatal("wrong answer")
	}
}

func TestInternetProbesOnlyJudgeTheServersOwnDNS(t *testing.T) {
	var cfg Config
	cfg.Interface.Addresses = []netip.Prefix{netip.MustParsePrefix("10.203.71.2/24")}
	if _, ok := newInternetProbes(cfg, nil); ok {
		t.Error("a profile without VPN DNS is judged")
	}
	cfg.Interface.DNS = []netip.Addr{netip.MustParseAddr("9.9.9.9")}
	if _, ok := newInternetProbes(cfg, nil); ok {
		t.Error("a profile with someone else's DNS is judged")
	}
	cfg.Interface.DNS = []netip.Addr{netip.MustParseAddr("10.203.71.1")}
	if _, ok := newInternetProbes(cfg, nil); !ok {
		t.Error("Chimera's own profile is not judged")
	}
}
