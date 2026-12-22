// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fastCarrierRetry(t *testing.T) {
	t.Helper()
	min, max, stable, dial := carrierRetryMin, carrierRetryMax, carrierStableAfter, carrierDialTimeout
	carrierRetryMin, carrierRetryMax, carrierStableAfter, carrierDialTimeout = 10*time.Millisecond, 40*time.Millisecond, time.Hour, 2*time.Second
	t.Cleanup(func() {
		carrierRetryMin, carrierRetryMax, carrierStableAfter, carrierDialTimeout = min, max, stable, dial
	})
}

func supervisedForTest(mode string) (*managedCarrier, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	sup := &carrierSupervision{}
	m := &managedCarrier{mode: mode, role: "client", cancel: cancel, done: make(chan struct{}), sup: sup}
	m.stop = sup.stopCurrent
	m.traffic = func() bool { i := sup.get(); return i != nil && i.traffic != nil && i.traffic() }
	return m, ctx
}

func waitFor(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A bridge whose reconnect budget is exhausted returns from Serve. The
// supervisor must re-establish it (after a failed dial here) and report why.
func TestCarrierSupervisorReestablishesExitedWorker(t *testing.T) {
	fastCarrierRetry(t)
	var dials atomic.Int32
	connect := func(ctx context.Context) (*carrierInstance, error) {
		n := dials.Add(1)
		if n == 2 {
			return nil, errors.New("server unreachable")
		}
		stopped := make(chan struct{})
		var once sync.Once
		i := &carrierInstance{stop: func() error { once.Do(func() { close(stopped) }); return nil }, traffic: func() bool { return true }}
		i.run = func() {
			if n == 1 {
				return // first worker gives up immediately
			}
			select {
			case <-stopped:
			case <-ctx.Done():
			}
		}
		i.lastError = func() string {
			if n == 1 {
				return "QUIC connection unavailable after 10 reconnect attempts"
			}
			return ""
		}
		return i, nil
	}
	m, ctx := supervisedForTest("quic")
	go m.supervise(ctx, connect, nil)
	waitFor(t, 5*time.Second, "re-established carrier", func() bool {
		s := m.status()
		return dials.Load() >= 3 && !s.Connecting && s.AuthenticatedEvidence
	})
	s := m.status()
	if !s.Running || s.StoppedUnexpectedly || s.Restarts != 1 {
		t.Fatalf("unexpected status %+v", s)
	}
	if !strings.Contains(s.LastError, "server unreachable") {
		t.Fatalf("last error not reported: %q", s.LastError)
	}
	if err := m.closeWithin(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.done:
	default:
		t.Fatal("supervisor still running after close")
	}
}

// Closing while the server is unreachable must return promptly.
func TestCarrierSupervisorCloseWhileUnreachable(t *testing.T) {
	fastCarrierRetry(t)
	var dials atomic.Int32
	connect := func(context.Context) (*carrierInstance, error) {
		dials.Add(1)
		return nil, errors.New("connection refused")
	}
	m, ctx := supervisedForTest("tls")
	go m.supervise(ctx, connect, nil)
	waitFor(t, 5*time.Second, "several dial attempts", func() bool { return dials.Load() >= 3 })
	if s := m.status(); !s.Connecting || s.LastError != "connection refused" || s.StoppedUnexpectedly {
		t.Fatalf("unexpected status %+v", s)
	}
	start := time.Now()
	if err := m.closeWithin(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("close took %v", d)
	}
}

// An instance that finishes connecting after shutdown began is stopped and
// never installed (no socket outlives close).
func TestCarrierSupervisorStopsInstanceCreatedDuringClose(t *testing.T) {
	fastCarrierRetry(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var stopped atomic.Bool
	connect := func(context.Context) (*carrierInstance, error) {
		close(entered)
		<-release // a listen that ignores context cancellation
		return &carrierInstance{stop: func() error { stopped.Store(true); return nil }, run: func() { t.Error("late instance must not run") }}, nil
	}
	m, ctx := supervisedForTest("quic")
	go m.supervise(ctx, connect, nil)
	<-entered
	result := make(chan error, 1)
	go func() { result <- m.closeWithin(2 * time.Second) }()
	waitFor(t, time.Second, "shutdown to begin", func() bool {
		m.sup.mu.Lock()
		defer m.sup.mu.Unlock()
		return m.sup.stopping
	})
	close(release)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if !stopped.Load() || m.sup.get() != nil {
		t.Fatal("late instance was not stopped or was installed")
	}
}

// Real carriers: the client starts before its server, reports connecting,
// and establishes once the server appears, without restarting the process.
func TestManagedCarrierClientStartsBeforeServer(t *testing.T) {
	fastCarrierRetry(t)
	for _, mode := range []string{"quic", "http3"} {
		t.Run(mode, func(t *testing.T) {
			a, e := GenerateKeyPair()
			if e != nil {
				t.Fatal(e)
			}
			b, e := GenerateKeyPair()
			if e != nil {
				t.Fatal(e)
			}
			ca, s, c := labCertificates(t)
			serverPort, clientPort, relayPort := labUDPPort(t), labUDPPort(t), labUDPPort(t)
			remotePort := labUDPPort(t)
			serverOptions := fmt.Sprintf("ChimeraCarrier = %s\nCarrierRole = server\nCarrierListen = %s\nCarrierCert = %s\nCarrierKey = %s\nCarrierPeerPin = %s\n", mode, labAddr(remotePort), s.cert, s.key, c.pin)
			clientOptions := fmt.Sprintf("ChimeraCarrier = %s\nCarrierRole = client\nCarrierListen = %s\nCarrierRemote = %s\nCarrierCert = %s\nCarrierKey = %s\n", mode, labAddr(relayPort), labAddr(remotePort), c.cert, c.key)
			serverOptions += "CarrierCA = " + ca + "\n"
			clientOptions += "CarrierCA = " + ca + "\nCarrierServerName = server.test\n"
			if mode == "http3" {
				clientOptions += "CarrierTarget = " + labAddr(serverPort) + "\n"
			}
			parse := func(k, peer KeyPair, p int, options, endpoint string, src, dst int) Config {
				text := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.%d/24\nListenPort = %d\nChimeraAllRuntime = true\n%s[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.%d/32\n", k.PrivateKey, src, p, options, peer.PublicKey, dst)
				if endpoint != "" {
					text += "Endpoint = " + endpoint + "\n"
				}
				cfg, e := ParseConfig(text)
				if e != nil {
					t.Fatal(e)
				}
				return cfg
			}
			sc := parse(a, b, serverPort, serverOptions, "", 1, 2)
			cc := parse(b, a, clientPort, clientOptions, labAddr(relayPort), 2, 1)

			client, e := startManagedCarrier(cc)
			if e != nil {
				t.Fatalf("client must start without a reachable server: %v", e)
			}
			t.Cleanup(func() {
				if err := client.close(); err != nil {
					t.Error(err)
				}
			})
			if st := client.status(); !st.Connecting || !st.Running || st.StoppedUnexpectedly {
				t.Fatalf("client should report connecting: %+v", st)
			}
			time.Sleep(300 * time.Millisecond)
			server, e := startManagedCarrier(sc)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() {
				if err := server.close(); err != nil {
					t.Error(err)
				}
			})
			waitFor(t, 30*time.Second, mode+" client establishment", func() bool { return !client.status().Connecting })
			if st := client.status(); !st.Running || st.StoppedUnexpectedly {
				t.Fatalf("unexpected client status %+v", st)
			}
		})
	}
}
