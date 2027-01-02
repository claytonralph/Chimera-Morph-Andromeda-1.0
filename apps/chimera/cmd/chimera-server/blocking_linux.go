// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Blocking of ads and trackers. A device asks for it over the tunnel, for
// itself only (see device_service_linux.go), and repeats that while it is
// connected, so the server keeps no settings. The DNS relay then answers that
// device's questions for names on the list with "no such name". The list is
// fetched only once a device wants it. No question is ever logged; there is
// one number per device, and it is not written down.

const (
	// The hosts list of Steven Black and contributors, MIT licence.
	blockListURL     = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
	blockListMax     = 32 << 20
	blockListMinimum = 1000 // fewer names: not the list but an error page
	blockListFresh   = 24 * time.Hour
	blockListRetry   = 5 * time.Minute
)

// firefoxCanary: Firefox looks this name up and keeps using the system's DNS,
// and with it the list, if it does not exist.
const firefoxCanary = "use-application-dns.net"

type adBlocker struct {
	seed  maphash.Seed
	names atomic.Pointer[[]uint64] // sorted hashes: a list of 100000 names takes 800 kB
	cache string                   // file for the list between restarts
	fetch func(context.Context) ([]byte, error)
	wants chan struct{}

	mu      sync.Mutex
	devices map[netip.Addr]*atomic.Uint64 // with blocking on; how many were blocked
}

func newAdBlocker(cache string) *adBlocker {
	return &adBlocker{seed: maphash.MakeSeed(), cache: cache, fetch: fetchBlockList, wants: make(chan struct{}, 1), devices: map[netip.Addr]*atomic.Uint64{}}
}

func fetchBlockList(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, blockListURL, nil)
	if err != nil {
		return nil, err
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answer %s", r.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, blockListMax+1))
	if err == nil && len(raw) > blockListMax {
		err = errors.New("the list is too big")
	}
	return raw, err
}

// run keeps the list fresh from the first device that wants it until ctx ends.
func (b *adBlocker) run(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-b.wants:
	}
	wait := time.Duration(0)
	if info, err := os.Stat(b.cache); err == nil {
		if raw, err := os.ReadFile(b.cache); err == nil && b.use(raw) == nil {
			wait = max(0, min(blockListFresh, blockListFresh-time.Since(info.ModTime())))
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		raw, err := b.fetch(ctx)
		if err == nil {
			err = b.use(raw)
		}
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("The list of ads and trackers could not be fetched: %v", err)
			}
			wait = blockListRetry
			continue
		}
		if err := b.keep(raw); err != nil {
			log.Printf("The list of ads and trackers could not be saved: %v", err)
		}
		log.Printf("Blocking of ads and trackers: %d names", b.size())
		wait = blockListFresh
	}
}

func (b *adBlocker) keep(raw []byte) error {
	next := b.cache + ".next"
	if err := os.MkdirAll(filepath.Dir(b.cache), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(next, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(next, b.cache)
}

// use reads a list with a name, or an address and names, on each line.
func (b *adBlocker) use(raw []byte) error {
	names := []uint64{b.hash(firefoxCanary)}
	lines := bufio.NewScanner(bytes.NewReader(raw))
	for lines.Scan() {
		line, _, _ := strings.Cut(lines.Text(), "#")
		for _, name := range strings.Fields(line) {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			// Without a dot it is a name of the computer itself.
			if _, err := netip.ParseAddr(name); err == nil || !strings.Contains(name, ".") || strings.HasSuffix(name, ".localdomain") {
				continue
			}
			names = append(names, b.hash(name))
		}
	}
	if err := lines.Err(); err != nil {
		return err
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) < blockListMinimum {
		return fmt.Errorf("only %d names in it", len(names))
	}
	b.names.Store(&names)
	return nil
}

func (b *adBlocker) hash(name string) uint64 { return maphash.String(b.seed, name) }

func (b *adBlocker) size() int {
	if p := b.names.Load(); p != nil {
		return len(*p)
	}
	return 0
}

// set turns blocking on or off for one device and reports how many names are
// on the list (0 until it is there) and how many questions were blocked.
func (b *adBlocker) set(device netip.Addr, on bool) (names int, blocked uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !on {
		delete(b.devices, device)
		return b.size(), 0
	}
	count := b.devices[device]
	if count == nil {
		count = new(atomic.Uint64)
		b.devices[device] = count
	}
	select {
	case b.wants <- struct{}{}:
	default:
	}
	return b.size(), count.Load()
}

// answer returns the reply for a blocked question, or nil to let it through.
func (b *adBlocker) answer(device netip.Addr, q []byte) []byte {
	names := b.names.Load()
	if names == nil {
		return nil
	}
	b.mu.Lock()
	count := b.devices[device.Unmap()]
	b.mu.Unlock()
	if count == nil {
		return nil
	}
	name, end := questionName(q)
	for name != "" {
		if _, found := slices.BinarySearch(*names, b.hash(name)); found {
			count.Add(1)
			return noSuchName(q, end)
		}
		_, parent, _ := strings.Cut(name, ".")
		if !strings.Contains(parent, ".") {
			return nil // never a whole top-level domain
		}
		name = parent
	}
	return nil
}

// questionName returns the name that a query with one question asks for, in
// small letters, and where that question ends.
func questionName(q []byte) (string, int) {
	if len(q) < dnsMinMessage || q[2]&0x78 != 0 || binary.BigEndian.Uint16(q[4:]) != 1 {
		return "", 0
	}
	var name []byte
	i := dnsMinMessage
	for {
		if i >= len(q) {
			return "", 0
		}
		n := int(q[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(q) || len(name)+n > 254 {
			return "", 0
		}
		if len(name) > 0 {
			name = append(name, '.')
		}
		name = append(name, q[i:i+n]...)
		i += n
	}
	if i+4 > len(q) {
		return "", 0
	}
	return string(bytes.ToLower(name)), i + 4
}

// noSuchName answers the question with NXDOMAIN and a small SOA record, which
// lets the device remember it for a minute.
func noSuchName(q []byte, end int) []byte {
	r := slices.Clone(q[:end])
	r[2] = 0x80 | q[2]&0x01 // an answer; recursion desired as asked
	r[3] = 0x80 | 3         // recursion available, NXDOMAIN
	clear(r[6:12])
	r[9] = 1 // one authority record
	soa := []byte{0, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22, 0, 0}
	for _, v := range []uint32{1, 3600, 600, 86400, 60} {
		soa = binary.BigEndian.AppendUint32(soa, v)
	}
	return append(r, soa...)
}
