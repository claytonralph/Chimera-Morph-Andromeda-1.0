// SPDX-License-Identifier: Apache-2.0

package dataplaneengine

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// hidingWire connects the output of one side to the other one.
type hidingWire struct {
	mu            sync.Mutex
	from, to      *Hiding[int]
	reals, covers int
	order         []byte
	times         []time.Time
}

func (w *hidingWire) SendPackets(_ int, packets [][]byte) {
	w.mu.Lock()
	for _, p := range packets {
		w.order = append(w.order, p[0])
		w.times = append(w.times, time.Now())
	}
	w.reals += len(packets)
	w.mu.Unlock()
	if w.to != nil {
		go w.to.Received(1, len(packets))
	}
}

func (w *hidingWire) SendCover(_ int, full bool) {
	c := w.from.Cover(1, full)
	w.mu.Lock()
	w.covers++
	w.times = append(w.times, time.Now())
	w.mu.Unlock()
	if w.to != nil {
		go w.to.Heard(1, c)
	}
}

func (w *hidingWire) count() (int, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.reals, w.covers
}

func hidingPair() (device, server *Hiding[int], up, down *hidingWire) {
	up, down = &hidingWire{}, &hidingWire{}
	device, server = NewHiding(false, up), NewHiding(true, down)
	up.from, up.to, down.from, down.to = device, server, server, device
	return
}

func TestHidingIsOffUntilTheDeviceAsks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		device, server, up, down := hidingPair()
		defer device.Close()
		defer server.Close()
		if device.Take(1, []byte{1}) || server.Take(1, []byte{1}) {
			t.Fatal("a packet was held back while hiding is off")
		}
		device.Set(1, HideOff)
		if _, c := up.count(); c != 0 {
			t.Fatal("cover was sent while hiding was never on")
		}
		device.Set(1, HideStrong)
		time.Sleep(time.Second)
		if server.Mode(1) != HideStrong {
			t.Fatal("the server did not follow")
		}
		if !server.Take(1, []byte{1}) {
			t.Fatal("the server does not pace its packets")
		}
		time.Sleep(20 * time.Second)
		if r, c := down.count(); r != 1 || c != 0 {
			t.Fatalf("a lone packet became %d real and %d cover packets", r, c)
		}
		for range 20 {
			server.Take(1, []byte{1})
		}
		time.Sleep(20 * time.Second)
		if _, c := down.count(); c < 200 || c > 8*hideRamp {
			t.Fatalf("20 packets got %d cover packets", c)
		}
		if !device.Answered(1) {
			t.Fatal("the device does not know that the server hides too")
		}
		device.Set(1, HideOff)
		time.Sleep(time.Second)
		if server.Mode(1) != HideOff || server.Take(1, []byte{1}) || device.Answered(1) {
			t.Fatal("the server did not stop")
		}
	})
}

func TestHidingKeepsOrderPaceAndBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		device, server, up, down := hidingPair()
		defer device.Close()
		defer server.Close()
		device.Set(1, HideLight)
		time.Sleep(time.Second)
		for i := range 200 {
			if !server.Take(1, []byte{byte(i)}) {
				t.Fatal("not taken")
			}
		}
		began := time.Now()
		if server.SmallPackets(1) || !device.SmallPackets(1) {
			t.Fatal("the server's packets must all have the full size, the device's must not")
		}
		time.Sleep(20 * time.Second)
		r, c := down.count()
		if r != 200 || c < 300 || c > 600 {
			t.Fatalf("%d real and %d cover packets", r, c)
		}
		for i, b := range down.order {
			if int(b) != i {
				t.Fatalf("packet %d came out in place %d", b, i)
			}
		}
		perTick := map[time.Duration]int{}
		for _, at := range down.times {
			perTick[at.Sub(began)]++
		}
		for at, n := range perTick {
			if n > 7 {
				t.Fatalf("%d packets at once after %v", n, at)
			}
		}
		if _, answers := up.count(); answers < r+c {
			t.Fatalf("the device answered %d of %d", answers, r+c)
		}
	})
}

func TestHidingLetsDownloadsRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		device, server, _, down := hidingPair()
		defer device.Close()
		defer server.Close()
		device.Set(1, HideLight)
		time.Sleep(time.Second)
		// A sender like TCP: never more than 200 packets on their way.
		began := time.Now()
		for sent := 0; sent < 100000; {
			for r, _ := down.count(); sent < r+200 && sent < 100000; sent++ {
				server.Take(1, []byte{1})
			}
			time.Sleep(time.Millisecond)
		}
		if took := time.Since(began); took > 12*time.Second {
			t.Fatalf("140 MB took %v", took)
		}
	})
}

func TestHidingDevicePacketsWaitForAPlaceButNotLong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := &hidingWire{}
		device := NewHiding[int](false, out)
		out.from = device
		defer device.Close()
		device.Set(1, HideLight)
		if device.Take(1, []byte{1}) {
			t.Fatal("waits although nothing arrives")
		}
		device.Received(1, 1)
		if !device.Take(1, []byte{1}) {
			t.Fatal("does not take the place it was given")
		}
		if device.Take(1, []byte{2}) {
			t.Fatal("waits although the server mixes in no cover")
		}
		time.Sleep(3 * hideTick)
		if r, c := out.count(); r != 1 || c != 3 { // three to tell the server
			t.Fatalf("one place was used for %d real and %d cover packets", r, c)
		}
		device.Heard(1, []byte{0, coverMagic, byte(HideLight)})
		time.Sleep(3 * hideTick)
		if _, c := out.count(); c != 4 {
			t.Fatal("an empty place was not filled")
		}
		if !device.Take(1, []byte{3}) {
			t.Fatal("does not wait for the next place")
		}
		time.Sleep(hideFlowing + 2*hideTick)
		if r, _ := out.count(); r != 2 {
			t.Fatal("still waits after the other side fell silent")
		}
		device.Heard(1, []byte{0, coverMagic, byte(HideLight)})
		device.Take(1, []byte{4})
		device.Take(1, []byte{5})
		device.Set(1, HideOff)
		time.Sleep(2 * hideTick)
		if r, _ := out.count(); r != 4 {
			t.Fatal("a packet was left behind when hiding was turned off")
		}
	})
}

func TestHidingServerForgetsASilentDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		device, server, _, _ := hidingPair()
		defer server.Close()
		device.Set(1, HideStrong)
		time.Sleep(time.Second)
		device.Close()
		time.Sleep(hideForget + time.Second)
		if server.Mode(1) != HideOff {
			t.Fatal("the server hides for a device that is gone")
		}
	})
}

func TestHidingIgnoresForeignPackets(t *testing.T) {
	server := NewHiding[int](true, &hidingWire{})
	defer server.Close()
	for _, p := range [][]byte{nil, {0}, {0, coverMagic}, {0, 1, 2}, {1, coverMagic, 2}, {0, coverMagic, 9}} {
		server.Heard(1, p)
	}
	if server.Mode(1) != HideOff {
		t.Fatal("a foreign packet turned hiding on")
	}
	var none *Hiding[int]
	none.Set(1, HideLight)
	none.Heard(1, nil)
	none.Received(1, 1)
	none.Close()
	if none.Take(1, nil) || none.Mode(1) != HideOff || none.Covers() != 0 || none.Answered(1) {
		t.Fatal("no hiding is not off")
	}
}

func TestHidingDoesNotHoldUpACall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		out := &hidingWire{}
		device := NewHiding[int](false, out)
		out.from = device
		defer device.Close()
		device.Set(1, HideStrong)
		device.Received(1, 1)
		device.Heard(1, []byte{0, coverMagic, byte(HideStrong)})
		held := 0
		for range 500 { // twenty seconds, a packet each way every 40 ms
			device.Received(1, 1)
			time.Sleep(30 * time.Millisecond) // its place is gone by then
			before, _ := out.count()
			if device.Take(1, []byte{1}) {
				time.Sleep(hideTick)
				if now, _ := out.count(); now == before {
					held++
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		if held > 105 { // the first four seconds
			t.Fatalf("%d of 500 packets had to wait", held)
		}
	})
}

// Packets still arrive and leave while the tunnel closes.
func TestHidingClosesUnderTraffic(t *testing.T) {
	for range 300 {
		device, _, up, _ := hidingPair()
		up.to = nil
		device.Set(1, HideLight)
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				for range 200 {
					device.Received(1, 1)
					device.Take(1, []byte{1})
				}
			})
		}
		device.Close()
		wg.Wait()
	}
}
