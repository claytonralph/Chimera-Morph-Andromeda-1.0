// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"chimera.dev/chimeraapp/internal/deviceservice"
)

func testList() []byte {
	var b strings.Builder
	b.WriteString("# a hosts file\n127.0.0.1 localhost\n127.0.0.1 localhost.localdomain\n0.0.0.0 0.0.0.0\n0.0.0.0 ads.example.com # bad\n0.0.0.0 Tracker.Example.NET.\n")
	for i := range blockListMinimum {
		fmt.Fprintf(&b, "0.0.0.0 filler%d.example.org\n", i)
	}
	return []byte(b.String())
}

func question(name string) []byte {
	q := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, part := range strings.Split(name, ".") {
		q = append(append(q, byte(len(part))), part...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func TestBlockingIsForTheDeviceThatAskedOnly(t *testing.T) {
	b := newAdBlocker(filepath.Join(t.TempDir(), "x", "list"))
	if err := b.use(testList()); err != nil {
		t.Fatal(err)
	}
	mine, other := netip.MustParseAddr("10.203.71.2"), netip.MustParseAddr("10.203.71.3")
	b.set(mine, true)
	for name, blocked := range map[string]bool{
		"ads.example.com": true, "ADS.example.COM": true, "sub.ads.example.com": true, "tracker.example.net": true,
		"use-application-dns.net": true, // Firefox then keeps to this DNS
		"example.com":             false, "notads.example.com": false, "localhost": false, "com": false, "example.net": false, "localhost.localdomain": false,
	} {
		q := question(name)
		r := b.answer(mine, q)
		if (r != nil) != blocked {
			t.Errorf("%s: blocked %v", name, r != nil)
		}
		if r != nil && (!validReply(q, r) || r[3]&15 != 3 || binary.BigEndian.Uint16(r[4:]) != 1) {
			t.Errorf("%s: bad answer % x", name, r)
		}
		if b.answer(other, q) != nil {
			t.Errorf("%s: blocked for a device that did not ask", name)
		}
	}
	if names, blocked := b.set(mine, true); names < blockListMinimum || blocked != 5 {
		t.Fatal(names, blocked)
	}
	b.set(mine, false)
	if b.answer(mine, question("ads.example.com")) != nil {
		t.Fatal("still blocked after turning it off")
	}
}

func TestBlockingSurvivesStrangeQuestions(t *testing.T) {
	b := newAdBlocker("")
	_ = b.use(testList())
	device := netip.MustParseAddr("10.203.71.2")
	b.set(device, true)
	q := question("ads.example.com")
	for n := range q {
		if b.answer(device, q[:n]) != nil {
			t.Fatal("answered a cut question", n)
		}
	}
	if b.answer(device, append(make([]byte, 12), 0xc0, 12, 0, 1, 0, 1)) != nil {
		t.Fatal("followed a pointer")
	}
}

func TestListIsFetchedOnlyWhenWantedAndKept(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cache, fetched := filepath.Join(t.TempDir(), "state", "list"), make(chan bool, 9)
	b := newAdBlocker(cache)
	b.fetch = func(context.Context) ([]byte, error) { fetched <- true; return testList(), nil }
	go b.run(ctx)
	select {
	case <-fetched:
		t.Fatal("fetched although no device asked")
	case <-time.After(50 * time.Millisecond):
	}
	b.set(netip.MustParseAddr("10.203.71.2"), true)
	<-fetched
	for range 100 {
		if b.size() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	again := newAdBlocker(cache)
	again.fetch = func(context.Context) ([]byte, error) { fetched <- true; return nil, errors.New("no network") }
	go again.run(ctx)
	again.set(netip.MustParseAddr("10.203.71.2"), true)
	time.Sleep(200 * time.Millisecond)
	if again.size() < blockListMinimum || len(fetched) != 0 {
		t.Fatal("the saved list was not used", again.size(), len(fetched))
	}
	if newAdBlocker("").use([]byte("<html>404 page.example.com</html>")) == nil {
		t.Fatal("an error page was taken for the list")
	}
}

func serveDevices(t *testing.T, service *deviceService) deviceservice.Dial {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = serveEndurancePeerStats(l, onlyLoopback, &enduranceProbeStats{}, service); close(done) }()
	t.Cleanup(func() { l.Close(); <-done })
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
	}
}

func TestDeviceServiceEndToEnd(t *testing.T) {
	b := newAdBlocker("")
	_ = b.use(testList())
	dial := serveDevices(t, newDeviceService(b))
	if got, err := deviceservice.SetBlocking(t.Context(), dial, true); err != nil || !got.On || got.Names < blockListMinimum {
		t.Fatal(got, err)
	}
	if b.answer(netip.MustParseAddr("127.0.0.1"), question("ads.example.com")) == nil {
		t.Fatal("not blocked")
	}
	if got, err := deviceservice.SetBlocking(t.Context(), dial, false); err != nil || got.On {
		t.Fatal(got, err)
	}
	// A server from before 1.3.0.
	if _, err := deviceservice.SetBlocking(t.Context(), serveDevices(t, nil), true); !errors.Is(err, deviceservice.ErrOldServer) {
		t.Fatal(err)
	}
}

func TestSpeedTest(t *testing.T) {
	service := newDeviceService(newAdBlocker(""))
	dial := serveDevices(t, service)
	for _, direction := range []string{deviceservice.Download, deviceservice.Upload} {
		if got, err := deviceservice.Megabits(t.Context(), dial, direction); err != nil || got < 100 {
			t.Fatal(direction, got, err)
		}
	}
	service.tests <- struct{}{} // another device is at it
	if _, err := deviceservice.Megabits(t.Context(), dial, deviceservice.Download); !errors.Is(err, deviceservice.ErrBusy) {
		t.Fatal("two tests at a time:", err)
	}
}

// The list as it is today, on machines that may use the internet.
func TestRealBlockList(t *testing.T) {
	if os.Getenv("CHIMERA_INTERNET_TESTS") != "1" {
		t.Skip("CHIMERA_INTERNET_TESTS=1 downloads the real list")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	raw, err := fetchBlockList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b := newAdBlocker(filepath.Join(t.TempDir(), "list"))
	if err := b.use(raw); err != nil {
		t.Fatal(err)
	}
	names := *b.names.Load()
	for name, want := range map[string]bool{"doubleclick.net": true, "www.google-analytics.com": true, "wikipedia.org": false, "github.com": false, "www.google.com": false} {
		if _, found := slices.BinarySearch(names, b.hash(name)); found != want {
			t.Errorf("%s is on the list: %t", name, found)
		}
	}
	t.Logf("%d names, %d bytes", len(names), len(raw))
}
