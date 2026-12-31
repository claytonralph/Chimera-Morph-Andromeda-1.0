// SPDX-License-Identifier: Apache-2.0

//go:build android

package awgadapter

import (
	"errors"
	"sync"
	"time"

	c "chimera.dev/contracts"
	"chimera.dev/door"
	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

// On Android the system owns the tunnel: its VPN service hands over the
// device, sets addresses, routes and DNS, and leads every program into it.
// Whatever the tunnel cannot deliver is lost, not sent past it, so the tunnel
// is the kill switch for as long as it exists. If Android ends the app, the
// tunnel ends too; Android's own setting "Block connections without VPN"
// covers that.

// AndroidHost is what the app offers.
type AndroidHost struct {
	// Establish opens the tunnel, replacing an earlier one in one step.
	Establish func(AndroidTunnel) (fd int, err error)
	// Up returns when Android sends the phone's traffic into the tunnel with
	// this name; until then a new socket would still go outside.
	Up func(name string) error
	// Gone returns when Android has taken down the tunnel that was closed
	// last. A new one can get the same name.
	Gone func()
	// Protect lets one socket leave outside the tunnel.
	Protect func(fd int) error
	// StateDir is private to the app.
	StateDir string
}

var android struct {
	sync.Mutex
	host    AndroidHost
	net     AndroidNetwork
	changed chan struct{} // closed at the next change
	live    awgtun.Device // the newest tunnel
	held    int           // a copy of the tunnel that keeps the internet blocked, or -1
}

func init() {
	android.changed, android.held = make(chan struct{}), -1
	holdTunnel = holdLiveAndroidTunnel
}

// SetAndroidHost must be called once, before anything connects.
func SetAndroidHost(h AndroidHost) {
	android.Lock()
	android.host = h
	android.Unlock()
	pqStoreDir = h.StateDir + "/pq"
	door.SetOutside(func(fd uintptr) error { return h.Protect(int(fd)) })
	awgconn.ChimeraSocketControl(door.OutsideControl)
}

// SetAndroidNetwork reports the network the phone is on now.
func SetAndroidNetwork(n AndroidNetwork) {
	android.Lock()
	defer android.Unlock()
	if n == android.net {
		return
	}
	android.net = n
	close(android.changed)
	android.changed = make(chan struct{})
}

func androidNetwork() (AndroidNetwork, <-chan struct{}) {
	android.Lock()
	defer android.Unlock()
	return android.net, android.changed
}

func (m *Manager) createTunnel(_ string, cfg Config) (awgtun.Device, error) {
	android.Lock()
	establish, up, gone, held := android.host.Establish, android.host.Up, android.host.Gone, android.held >= 0
	android.Unlock()
	if establish == nil || up == nil {
		return nil, errors.New("Android's VPN service is not there")
	}
	if !held && gone != nil {
		gone()
	}
	fd, err := establish(androidTunnel(cfg))
	if err != nil {
		return nil, err
	}
	// Between two servers the new tunnel has to block from its first moment,
	// even if the connection to the server then fails.
	keep := -1
	if m.keepBlocked.Load() {
		if keep, err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		defer func() { _ = unix.Close(keep) }()
	}
	tun, name, err := awgtun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if err := up(name); err != nil {
		_ = tun.Close()
		return nil, err
	}
	android.Lock()
	android.live = tun
	android.Unlock()
	if keep >= 0 {
		holdAndroidTunnel(keep) // and only now let go of the earlier one
	}
	return tun, nil
}

// holdLiveAndroidTunnel does nothing without a tunnel that is still open.
func holdLiveAndroidTunnel() {
	android.Lock()
	tun, held := android.live, android.held >= 0
	android.Unlock()
	if tun == nil || held {
		return
	}
	if c, err := tun.File().SyscallConn(); err == nil {
		_ = c.Control(func(fd uintptr) { holdAndroidTunnel(int(fd)) })
	}
}

// holdAndroidTunnel keeps the tunnel open without anyone reading it. With -1
// it lets go of it.
func holdAndroidTunnel(fd int) {
	next := -1
	if fd >= 0 {
		if n, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0); err == nil {
			next = n
		}
	}
	android.Lock()
	old := android.held
	android.held = next
	android.Unlock()
	if old >= 0 {
		_ = unix.Close(old)
	}
}

type androidSystemNetwork struct{}

func (androidSystemNetwork) ConfigureNetwork(c.NetworkPlan) (func() error, error) {
	return func() error { return nil }, nil
}

func bindOwnedNativeNetwork(c.NetworkConfigurator, awgtun.Device, string) (c.NetworkConfigurator, error) {
	return androidSystemNetwork{}, nil
}

func (m *Manager) startFullTunnel(_ string, cfg Config) (func() error, error) {
	first, changed := androidNetwork()
	stop := make(chan struct{})
	m.log("INFO", "Full tunnel active: Android sends everything through the VPN, %s, DNS %v", ipv6Note(cfg), androidTunnel(cfg).DNS)
	go func() {
		now := first
		for {
			select {
			case <-stop:
				return
			case <-changed:
			}
			// Android reports a change of network in several steps.
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
			var n AndroidNetwork
			n, changed = androidNetwork()
			if n == now {
				continue
			}
			now = n
			if n.present() {
				m.log("INFO", "Mobility: the phone is on another network now")
				m.rebindAfterRoam(cfg)
			}
		}
	}()
	return func() error {
		close(stop)
		if !m.keepBlocked.Load() {
			holdAndroidTunnel(-1)
		}
		return nil
	}, nil
}

func currentNetworkIdentity() (gateway, mac string) {
	n, _ := androidNetwork()
	return n.identity(), ""
}

const currentNetworkIdentitySupported = true

func networkPresent() bool {
	n, _ := androidNetwork()
	return n.present()
}

func canKeepBlocked() bool    { return true }
func warmNativeShell()        {}
func hostHasIPv6(string) bool { return true }

// BlockLeftBehind reports whether the tunnel of an earlier session is still
// kept to block the internet. Android removes it if the app ends.
func BlockLeftBehind() (bool, error) {
	android.Lock()
	defer android.Unlock()
	return android.held >= 0, nil
}

// RecoverHost gives the phone its normal internet back.
func RecoverHost(func(string, string, ...any)) error {
	holdAndroidTunnel(-1)
	return nil
}

// RecoverStaleResolver has nothing to do: VPN DNS belongs to the tunnel.
func RecoverStaleResolver(func(string, string, ...any)) error { return nil }
