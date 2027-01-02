// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"chimera.dev/chimeraapp/internal/deviceservice"
	"chimera.dev/chimeraapp/internal/serversetup"
	"chimera.dev/contracts"
)

// statusManager reports what the test sets.
type statusManager struct {
	fixtureManager
	mu     *sync.Mutex
	status *contracts.Status
}

func (m statusManager) Status() contracts.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return *m.status
}

func TestBlockingIsAskedForAgainAfterEveryConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex // for everything that the test changes
		status := contracts.Status{}
		a := &appServer{manager: statusManager{mu: &mu, status: &status}, blocking: newAdBlocking(), endurance: &enduranceRecorder{}}
		var asked []bool
		answer, problem := deviceservice.Blocking{}, error(nil)
		a.blocking.set = func(_ context.Context, _ netip.Addr, on bool) (deviceservice.Blocking, error) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, on)
			return answer, problem
		}
		ctx, cancel := context.WithCancel(t.Context())
		go a.keepBlocking(ctx)
		look := func(wait time.Duration, state string, times int) {
			t.Helper()
			mu.Lock()
			asked = nil
			mu.Unlock()
			time.Sleep(wait)
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if got := a.blocking.now().State; got != state || len(asked) != times {
				t.Fatalf("state %s, asked %v; want %s and %d times", got, asked, state, times)
			}
		}
		change := func(f func()) {
			mu.Lock()
			defer mu.Unlock()
			f()
		}
		look(3*time.Second, "off", 0)
		change(func() { status.Active, status.Connected = true, true })
		look(3*time.Minute, "off", 1) // the server may remember an earlier yes
		a.blockAds.Store(true)
		a.blocking.changed()
		look(2*time.Second, "waiting", 1) // no list yet
		change(func() { answer = deviceservice.Blocking{On: true, Names: 5} })
		look(6*time.Second, "on", 1)
		look(time.Minute, "on", 1)
		change(func() { status.Connected = false })
		look(2*time.Second, "waiting", 0)
		change(func() { status.Connected, problem = true, deviceservice.ErrOldServer })
		look(2*time.Second, "old_server", 1)
		change(func() { problem = errors.New("no answer") })
		a.blocking.changed()
		look(2*time.Second, "unavailable", 1)
		a.blockAds.Store(false)
		a.blocking.changed()
		change(func() { problem = nil })
		look(2*time.Second, "off", 1)
		cancel()
		synctest.Wait()
	})
}

func TestDistanceToServers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	if got := serverDoor("[Interface]\nAutopilotTLS = " + address + "\n[Peer]\n"); got != address {
		t.Fatal(got)
	}
	if got := distance(t.Context(), address); got.Milliseconds < 1 || got.Problem != "" {
		t.Fatal(got)
	}
	l.Close()
	if got := distance(t.Context(), address); got.Problem != "no answer" {
		t.Fatal(got)
	}
	if got := distance(t.Context(), serverDoor("[Interface]\nAutopilotTLS = evil.example:443")); got.Problem != "cannot be measured" {
		t.Fatal(got)
	}
}

func TestThisDeviceIsMarked(t *testing.T) {
	devices := []serversetup.Device{{Name: "a", Address: "10.203.71.2"}, {Name: "b", Address: "10.203.71.3"}}
	saved := []storedServer{{Name: "broken", Config: "x"}, {Name: "mine", Config: fixtureProfile("10.203.71.3/24", "203.0.113.7:51820")}}
	markOwn(devices, "203.0.113.9", saved)
	if devices[1].Own {
		t.Fatal("marked a device of another server")
	}
	markOwn(devices, "203.0.113.7", saved)
	if devices[0].Own || !devices[1].Own {
		t.Fatal(devices)
	}
}

func fixtureProfile(address, endpoint string) string {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
	return "[Interface]\nPrivateKey = " + key + "\nAddress = " + address + "\n[Peer]\nPublicKey = " + key + "\nEndpoint = " + endpoint + "\nAllowedIPs = 0.0.0.0/0\n"
}
