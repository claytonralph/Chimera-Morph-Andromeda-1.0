// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"chimera.dev/chimeraapp/internal/deviceservice"
)

// deviceService answers what the app asks its server over the tunnel, next to
// the endurance probe and on the same port. A device can only speak for
// itself: its tunnel address, which the tunnel's keys vouch for, names it.
type deviceService struct {
	blocker *adBlocker
	tests   chan struct{} // one speed test at a time
}

func newDeviceService(b *adBlocker) *deviceService {
	return &deviceService{blocker: b, tests: make(chan struct{}, 1)}
}

// serve answers one request; false means that it is not one.
func (s *deviceService) serve(c net.Conn, device netip.Addr, request string) bool {
	command, ok := strings.CutPrefix(strings.TrimRight(request, " "), deviceservice.Prefix)
	if !ok || s == nil {
		return false
	}
	switch command {
	case deviceservice.BlockOn, deviceservice.BlockOff:
		on := command == deviceservice.BlockOn
		names, blocked := s.blocker.set(device, on)
		return reply(c, deviceservice.Blocking{On: on, Names: names, Blocked: blocked})
	case deviceservice.Download, deviceservice.Upload:
		select {
		case s.tests <- struct{}{}:
			defer func() { <-s.tests }()
		default:
			return reply(c, deviceservice.Speed{Busy: true})
		}
		end := time.Now().Add(deviceservice.TestTime)
		if c.SetDeadline(end.Add(5*time.Second)) != nil {
			return false
		}
		if command == deviceservice.Download {
			return sendUntil(c, end)
		}
		if !reply(c, deviceservice.Speed{}) { // go ahead
			return false
		}
		begin := time.Now()
		n, _ := io.Copy(io.Discard, io.LimitReader(c, deviceservice.TestBytes))
		return reply(c, deviceservice.Speed{Bytes: n, Milliseconds: time.Since(begin).Milliseconds()})
	}
	return false
}

func reply(c net.Conn, v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	_, err = c.Write(append(raw, '\n'))
	return err == nil
}

// sendUntil sends bytes that do not compress.
func sendUntil(c net.Conn, end time.Time) bool {
	if !reply(c, deviceservice.Speed{}) {
		return false
	}
	block := make([]byte, 64<<10)
	_, _ = rand.Read(block)
	for sent := 0; sent < deviceservice.TestBytes && time.Now().Before(end); sent += len(block) {
		if _, err := c.Write(block); err != nil {
			return false
		}
	}
	return true
}

// startAdBlocker connects the blocker to the DNS relay.
func startAdBlocker(ctx context.Context) *adBlocker {
	b := newAdBlocker("/var/lib/chimera/blocklist")
	relayFilter = b.answer
	go b.run(ctx)
	return b
}
