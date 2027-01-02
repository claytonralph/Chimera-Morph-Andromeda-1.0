// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bufio"
	"chimera.dev/chimeraapp/internal/deviceservice"
	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
	coreprofile "chimera.dev/configengine/profile"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func setupEndurance(path string) error {
	if os.Geteuid() != 0 {
		return errors.New("run as root")
	}
	fmt.Print("Paste the Windows CLIENT PUBLIC KEY, then press Enter: ")
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	key := strings.TrimSpace(line)
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != key {
		return errors.New("invalid client public key")
	}
	p, err := coreprofile.GenerateKeyPair()
	if err != nil {
		return err
	}
	body := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.203.71.1/24\nListenPort = 51820\nMTU = 1420\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.203.71.2/32\n", p.PrivateKey, key)
	if _, err = profilecompat.ParseConfig(body); err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(body)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		_ = os.Remove(path)
		return errors.Join(err, closeErr)
	}
	fmt.Printf("\nSERVER PUBLIC KEY (paste into Windows app):\n%s\n\n", p.PublicKey)
	return nil
}

// enduranceProbePort is where the server answers the app's 24-hour
// endurance probe, on its own tunnel address.
const enduranceProbePort = deviceservice.Port

func listenEndurance(addr netip.Addr) (net.Listener, error) {
	return net.Listen("tcp4", netip.AddrPortFrom(addr, enduranceProbePort).String())
}

// enrolledPeer reports whether addr belongs to one of the server's devices.
func enrolledPeer(cfg coreprofile.Config) func(netip.Addr) bool {
	return func(addr netip.Addr) bool {
		for _, p := range cfg.Peers {
			for _, r := range p.AllowedIPs {
				if r.Contains(addr) {
					return true
				}
			}
		}
		return false
	}
}

// A slow or broken TCP connection must not block all subsequent probes.
// Admission is bounded and restricted to the server's enrolled devices.
type enduranceProbeStats struct {
	accepted, succeeded, failed, rejected atomic.Uint64
}

func serveEndurancePeerStats(l net.Listener, allowed func(netip.Addr) bool, stats *enduranceProbeStats, service *deviceService) error {
	slots := make(chan struct{}, 8)
	var workers sync.WaitGroup
	var mu sync.Mutex
	type ownedConnection struct{ net.Conn }
	active := make(map[*ownedConnection]struct{})
	defer func() {
		// Accept has ended: no further admissions. Close all admitted
		// sockets before joining workers, rather than awaiting deadlines.
		mu.Lock()
		connections := make([]*ownedConnection, 0, len(active))
		for c := range active {
			connections = append(connections, c)
		}
		mu.Unlock()
		for _, c := range connections {
			_ = c.Close()
		}
		workers.Wait()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			return fmt.Errorf("endurance listener accept: %w", err)
		}
		from, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil || !allowed(from.Addr().Unmap()) {
			stats.rejected.Add(1)
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			stats.rejected.Add(1)
			c.Close()
			continue
		}
		owned := &ownedConnection{c}
		mu.Lock()
		active[owned] = struct{}{}
		mu.Unlock()
		stats.accepted.Add(1)
		workers.Add(1)
		go func(c *ownedConnection) {
			defer workers.Done()
			defer func() { <-slots }()
			defer func() {
				_ = c.Close()
				mu.Lock()
				delete(active, c)
				mu.Unlock()
			}()
			if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				stats.failed.Add(1)
				return
			}
			b := make([]byte, 32)
			if _, err := io.ReadFull(c, b); err != nil {
				stats.failed.Add(1)
				return
			}
			if service.serve(c, from.Addr().Unmap(), string(b)) {
				stats.succeeded.Add(1)
				return
			}
			if _, err := hex.DecodeString(string(b)); err != nil {
				stats.failed.Add(1)
				return
			}
			if n, err := c.Write(b); err != nil || n != len(b) {
				stats.failed.Add(1)
				return
			}
			stats.succeeded.Add(1)
		}(owned)
	}
}
