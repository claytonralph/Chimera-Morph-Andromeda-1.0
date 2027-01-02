// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"chimera.dev/chimeraapp/internal/deviceservice"
)

// adBlocking asks the server to block ads and trackers for this device, again
// after every connection and every minute, since the server forgets it when it
// restarts.
type adBlocking struct {
	mu   sync.Mutex
	view blockingView
	kick chan struct{}
	set  func(context.Context, netip.Addr, bool) (deviceservice.Blocking, error) // tests replace it
}

// blockingView: State is off, waiting (for the connection or the server's
// list), on, old_server or unavailable.
type blockingView struct {
	State   string `json:"state"`
	Names   int    `json:"names,omitempty"`
	Blocked uint64 `json:"blocked,omitempty"`
}

const (
	blockingLook   = time.Second
	blockingRepeat = time.Minute
	blockingRetry  = 5 * time.Second
)

func newAdBlocking() *adBlocking {
	return &adBlocking{kick: make(chan struct{}, 1), view: blockingView{State: "off"},
		set: func(ctx context.Context, server netip.Addr, on bool) (deviceservice.Blocking, error) {
			return deviceservice.SetBlocking(ctx, deviceservice.At(server), on)
		}}
}

func (b *adBlocking) now() *blockingView {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	v := b.view
	return &v
}

func (b *adBlocking) show(v blockingView) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.view = v
}

// changed makes a new choice take effect at once.
func (b *adBlocking) changed() {
	if b == nil {
		return
	}
	select {
	case b.kick <- struct{}{}:
	default:
	}
}

func (a *appServer) keepBlocking(ctx context.Context) {
	b := a.blocking
	tick := time.NewTicker(blockingLook)
	defer tick.Stop()
	var next time.Time // the server has to be told then; zero: now
	said := false      // whether it was told at all in this connection
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-b.kick:
			next, said = time.Time{}, false
		}
		s := a.manager.Status()
		if !s.Active || !s.Connected {
			next, said = time.Time{}, false
			state := "off"
			if a.blockAds.Load() {
				state = "waiting"
			}
			b.show(blockingView{State: state})
			continue
		}
		on := a.blockAds.Load()
		if said && !on || time.Now().Before(next) {
			continue
		}
		asking, cancel := context.WithTimeout(ctx, 10*time.Second)
		got, err := b.set(asking, a.endurance.currentTarget(), on)
		cancel()
		view := blockingView{State: "off"}
		next = time.Now().Add(blockingRepeat)
		switch {
		case !on:
			said = err == nil || errors.Is(err, deviceservice.ErrOldServer)
			if !said {
				next = time.Now().Add(blockingRetry)
			}
		case errors.Is(err, deviceservice.ErrOldServer):
			view.State = "old_server"
		case err != nil:
			view.State, next = "unavailable", time.Now().Add(blockingRetry)
		case got.Names == 0:
			view.State, next = "waiting", time.Now().Add(blockingRetry)
		default:
			view = blockingView{State: "on", Names: got.Names, Blocked: got.Blocked}
		}
		b.show(view)
	}
}

// speedTest measures the connection to the server through the tunnel.
type speedTest struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	state  speedState
}

type speedState struct {
	Running  bool    `json:"running"`
	Step     string  `json:"step,omitempty"` // ping, download or upload
	Ping     int64   `json:"ping,omitempty"` // milliseconds
	Download float64 `json:"download,omitempty"`
	Upload   float64 `json:"upload,omitempty"`
	Error    string  `json:"error,omitempty"`
}

// speed: POST starts, GET reports, DELETE cancels.
func (a *appServer) speed(w http.ResponseWriter, r *http.Request) {
	t := &a.speedTest
	t.mu.Lock()
	defer t.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, t.state)
	case http.MethodDelete:
		if t.cancel != nil {
			t.cancel()
		}
		writeJSON(w, struct{}{})
	case http.MethodPost:
		if s := a.manager.Status(); !s.Active || !s.Connected {
			http.Error(w, "press ON first: the test measures the connection to your server", http.StatusConflict)
			return
		}
		if t.state.Running {
			http.Error(w, "a test is already running", http.StatusConflict)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		t.cancel, t.state = cancel, speedState{Running: true, Step: "ping"}
		go func() {
			defer cancel()
			t.run(ctx, a.endurance.currentTarget())
		}()
		writeJSON(w, t.state)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (t *speedTest) change(f func(*speedState)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f(&t.state)
}

func (t *speedTest) run(ctx context.Context, server netip.Addr) {
	err := func() error {
		best := int64(-1)
		for range 5 {
			if answer, ms := tunnelProbe(ctx, server); answer == "ok" && (best < 0 || ms < best) {
				best = ms
			}
		}
		if best < 0 {
			return errors.New("the server does not answer the test")
		}
		// Opening the connection and asking are two round trips.
		t.change(func(s *speedState) { s.Ping, s.Step = max(1, best/2), deviceservice.Download })
		down, err := deviceservice.Megabits(ctx, deviceservice.At(server), deviceservice.Download)
		if err != nil {
			return err
		}
		t.change(func(s *speedState) { s.Download, s.Step = down, deviceservice.Upload })
		up, err := deviceservice.Megabits(ctx, deviceservice.At(server), deviceservice.Upload)
		t.change(func(s *speedState) { s.Upload = up })
		return err
	}()
	t.change(func(s *speedState) {
		s.Running, s.Step = false, ""
		switch {
		case err == nil:
		case errors.Is(ctx.Err(), context.Canceled):
			s.Error = "stopped"
		case errors.Is(err, deviceservice.ErrOldServer), errors.Is(err, deviceservice.ErrBusy):
			s.Error = err.Error()
		default:
			s.Error = "the test broke off; try again"
		}
	})
}

// serverDistance is how long a saved server takes to answer.
type serverDistance struct {
	Name         string `json:"name"`
	Milliseconds int64  `json:"ms"`
	Problem      string `json:"problem,omitempty"`
}

// distances measures all saved servers, in their order. It opens an ordinary
// connection to each, as a browser would.
func (a *appServer) distances(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.manager.Status().Active {
		http.Error(w, "press OFF first: with the VPN on, every way leads through your present server", http.StatusConflict)
		return
	}
	saved := a.savedServers()
	out := make([]serverDistance, len(saved))
	var wg sync.WaitGroup
	for i, s := range saved {
		wg.Go(func() { out[i] = distance(r.Context(), serverDoor(s.Config)); out[i].Name = s.Name })
	}
	wg.Wait()
	writeJSON(w, map[string]any{"servers": out})
}

func distance(ctx context.Context, address string) serverDistance {
	if address == "" {
		return serverDistance{Problem: "cannot be measured"}
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	best := time.Duration(0)
	for range 4 {
		begin := time.Now()
		c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", address)
		if err != nil {
			break
		}
		// A coarse clock can say that no time has passed.
		if took := max(1, time.Since(begin)); best == 0 || took < best {
			best = took
		}
		c.Close()
	}
	if best == 0 {
		return serverDistance{Problem: "no answer"}
	}
	return serverDistance{Milliseconds: max(1, best.Milliseconds())}
}

// serverDoor is the TCP address of the server that a profile names.
func serverDoor(profile string) string {
	for line := range strings.Lines(profile) {
		if key, value, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(key), "AutopilotTLS") {
			value = strings.TrimSpace(value)
			if _, err := netip.ParseAddrPort(value); err == nil {
				return value
			}
		}
	}
	return ""
}
