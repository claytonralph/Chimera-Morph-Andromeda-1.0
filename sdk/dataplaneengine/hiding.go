// SPDX-License-Identifier: Apache-2.0

package dataplaneengine

import (
	"math"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Hiding makes it harder to tell from the outside what someone does inside the
// tunnel. Encryption hides the content, but every website has its own rhythm of
// packet sizes and bursts, and that rhythm can be recognised.
//
// While it is on, packets have one of two sizes, and what happens looks alike
// whatever it is, after RegulaTor (Holland and Hopper, PETS 2022). The server
// sends at an even pace: a real packet when it has one, a packet that carries
// nothing when it has none, until a random budget is used up. The device answers
// each packet it receives with one of its own, real or empty, so its side says
// nothing new. Real packets wait for their place, mostly a few milliseconds;
// when many are waiting the pace goes up.
//
// It costs data, and it cannot hide that a lot was transferred, or for how long.
//
// The device decides. Its cover packets carry the mode, and the server follows
// for as long as it keeps hearing it.
type Hiding[K comparable] struct {
	server bool
	out    HidingOutput[K]
	peers  sync.Map // K -> *hiddenPeer[K]
	covers atomic.Uint64
	gate   sync.Mutex // orders the start of work and Close
	closed bool
	done   chan struct{}
	wg     sync.WaitGroup
}

// HidingOutput sends for Hiding: packets that waited, in order, and cover
// packets, either small ones or full ones.
type HidingOutput[K comparable] interface {
	SendPackets(K, [][]byte)
	SendCover(peer K, full bool)
}

// HideMode is how much cover traffic to spend.
type HideMode uint32

const (
	HideOff HideMode = iota
	HideLight
	HideStrong
)

// ParseHideMode reads a mode as the app writes it.
func ParseHideMode(s string) (HideMode, bool) {
	switch s {
	case "off", "":
		return HideOff, true
	case "light":
		return HideLight, true
	case "strong":
		return HideStrong, true
	}
	return HideOff, false
}

func (m HideMode) String() string {
	switch m {
	case HideLight:
		return "light"
	case HideStrong:
		return "strong"
	}
	return "off"
}

// The values come from replaying recorded page loads against a classifier, see
// docs/TRAFFIC-HIDING.md.
const (
	hideTick     = 10 * time.Millisecond
	hideRate     = 600.0                  // the server's packets a second
	hideTail     = 3 * time.Second        // cover goes on this long after the last real packet
	hideNew      = time.Second            // what comes after a pause this long is a new activity with a new budget
	hideFew      = 12                     // the first packets of an activity get no cover, or every small exchange
	hideRamp     = 40                     // of a computer at rest would cost a lot; then this many for each packet
	hideWait     = 150 * time.Millisecond // no queue may take longer than this to empty once the pace is up
	hideDouble   = 600.0                  // packets of a download after which its pace has doubled
	hideQueueMax = 4096

	hideFlowing   = 250 * time.Millisecond // the device waits for places only while packets arrive
	hidePageLoad  = 4 * time.Second        // and only this long after an activity began: a call or a game
	hidePatient   = 400 * time.Millisecond // must not be held up. Until then a packet waits at most this long.
	hideAnswerMax = 64                     // more waiting than this is an upload: let it go

	hideForget = 2 * time.Minute // the server stops when the device has gone quiet about it
	coverMagic = 0xc7
	coverSmall = 16  // fits the small packet size
	coverFull  = 400 // does not, so it is padded to the full one
)

// hideSize is how many packets an activity can have before its size shows. A
// larger one is a download: the pace doubles again and again, because slowing it
// down would hide nothing.
func hideSize(m HideMode) int {
	if m == HideStrong {
		return 1200
	}
	return 600
}

type waiting struct {
	packet []byte
	since  time.Time
}

type hiddenPeer struct {
	bulk    atomic.Bool // more packets than a page has
	mode    atomic.Uint32
	heard   atomic.Int64 // when the other side last sent cover, UnixNano
	mu      sync.Mutex
	queue   []waiting
	running bool
	real    time.Time // the last real packet, either direction
	sent    time.Time // the last real packet this side had to send
	count   int       // real packets of this side in this activity
	places  int       // device: packets answered in this activity
	fresh   int       // device: places from the last tick …
	due     int       // … and from the one before, to be filled now
	covered bool      // device: the server has mixed in cover in this activity
	budget  int       // server: cover packets this activity may use …
	spent   int       // … and has used
	arrived time.Time // device: anything received
	since   time.Time // device: when this activity began
}

// NewHiding prepares hiding for one tunnel device.
func NewHiding[K comparable](server bool, out HidingOutput[K]) *Hiding[K] {
	return &Hiding[K]{server: server, out: out, done: make(chan struct{})}
}

func (h *Hiding[K]) find(k K) *hiddenPeer {
	if p, ok := h.peers.Load(k); ok {
		return p.(*hiddenPeer)
	}
	return nil
}

func (h *Hiding[K]) peer(k K) *hiddenPeer {
	if p := h.find(k); p != nil {
		return p
	}
	p, _ := h.peers.LoadOrStore(k, &hiddenPeer{})
	return p.(*hiddenPeer)
}

// Set chooses the mode for a peer and tells the other side at once.
func (h *Hiding[K]) Set(k K, m HideMode) {
	if h == nil {
		return
	}
	p := h.find(k)
	if p == nil {
		if m == HideOff {
			return // nothing to turn off, nobody to tell
		}
		p = h.peer(k)
	}
	p.mode.Store(uint32(m)) // what still waits goes out at the next tick
	for range 3 {           // one may get lost
		h.out.SendCover(k, false)
	}
}

// Mode is the mode in use for a peer.
func (h *Hiding[K]) Mode(k K) HideMode {
	if h == nil {
		return HideOff
	}
	p := h.find(k)
	if p == nil {
		return HideOff
	}
	m := HideMode(p.mode.Load())
	if m != HideOff && h.server && time.Since(time.Unix(0, p.heard.Load())) > hideForget {
		p.mode.Store(uint32(HideOff))
		return HideOff
	}
	return m
}

// SmallPackets reports whether short packets to a peer may be short on the wire.
// Not from the server: between its full ones each would show that a request came.
// In a transfer larger than a page there is nothing left to hide.
func (h *Hiding[K]) SmallPackets(k K) bool {
	if h == nil || !h.server {
		return true
	}
	p := h.find(k)
	return p == nil || p.bulk.Load()
}

// Answered reports whether the other side hides its direction as well.
func (h *Hiding[K]) Answered(k K) bool {
	if h == nil {
		return false
	}
	p := h.find(k)
	return p != nil && p.mode.Load() != uint32(HideOff) && time.Since(time.Unix(0, p.heard.Load())) < hideForget
}

// Covers is how many cover packets were sent.
func (h *Hiding[K]) Covers() uint64 {
	if h == nil {
		return 0
	}
	return h.covers.Load()
}

// Cover is the content of a cover packet. A first byte of zero is what the
// backend, and every Chimera before this, takes for a keepalive and ignores.
func (h *Hiding[K]) Cover(k K, full bool) []byte {
	size := coverSmall
	if full {
		size = coverFull
	}
	out := make([]byte, size)
	out[1], out[2] = coverMagic, byte(h.Mode(k))
	return out
}

// Heard takes in a cover packet from the other side.
func (h *Hiding[K]) Heard(k K, packet []byte) {
	if h == nil || len(packet) < 3 || packet[0] != 0 || packet[1] != coverMagic || packet[2] > byte(HideStrong) {
		return
	}
	p := h.find(k)
	if p == nil {
		if !h.server || packet[2] == byte(HideOff) {
			return
		}
		p = h.peer(k)
	}
	if packet[2] == byte(HideOff) {
		p.heard.Store(0)
	} else {
		p.heard.Store(time.Now().UnixNano())
	}
	if h.server {
		p.mode.Store(uint32(packet[2]))
		return
	}
	h.answer(k, p, 1, true)
}

// Received notes real packets from a peer.
func (h *Hiding[K]) Received(k K, count int) {
	if h == nil || count <= 0 || h.Mode(k) == HideOff {
		return
	}
	p := h.find(k)
	if p == nil {
		return // the tunnel is closing
	}
	if !h.server {
		h.answer(k, p, count, false)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running {
		p.real = time.Now()
	}
}

// Take is offered every packet before it goes out, and keeps a copy of it when
// the packet has to wait for its place. False means: send it now.
func (h *Hiding[K]) Take(k K, packet []byte) bool {
	if h == nil || h.Mode(k) == HideOff {
		return false
	}
	p := h.find(k)
	if p == nil {
		return false // the tunnel is closing
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	size := hideSize(HideMode(p.mode.Load()))
	if now.Sub(p.sent) > hideNew {
		p.count, p.spent, p.budget = 0, 0, rand.IntN(size/2+1)+size/2
	}
	p.sent = now
	p.count++
	p.bulk.Store(p.count > size)
	if h.server {
		if len(p.queue) >= hideQueueMax {
			return true // full: dropped, which is how TCP learns to slow down
		}
		p.real = now
		if !h.startLocked(k, p) {
			return false
		}
		p.queue = append(p.queue, waiting{slices.Clone(packet), now})
		return true
	}
	if len(p.queue) >= p.fresh+p.due && (!p.covered || now.Sub(p.arrived) > hideFlowing) {
		return false // there is no place, and nothing arrives that would make one
	}
	if p.count > size || now.Sub(p.since) > hidePageLoad { // an upload, or a call
		h.sendLocked(k, p, len(p.queue))
		return false
	}
	if !h.startLocked(k, p) {
		return false
	}
	p.queue = append(p.queue, waiting{slices.Clone(packet), now})
	if len(p.queue) > hideAnswerMax {
		h.sendLocked(k, p, len(p.queue))
	}
	return true
}

// answer gives the device its places, one for every packet that arrived.
func (h *Hiding[K]) answer(k K, p *hiddenPeer, count int, cover bool) {
	if HideMode(p.mode.Load()) == HideOff {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if !cover {
		if now.Sub(p.real) > hideNew {
			p.since, p.places, p.covered = now, 0, false
		}
		p.real = now
	}
	p.covered = p.covered || cover
	p.arrived = now
	p.places += count
	if p.places > 2*hideSize(HideMode(p.mode.Load())) {
		return // a download, which acknowledges itself
	}
	p.fresh += count
	h.startLocked(k, p)
}

func (h *Hiding[K]) sendLocked(k K, p *hiddenPeer, n int) {
	if n == 0 {
		return
	}
	packets := make([][]byte, n)
	for i := range packets {
		packets[i] = p.queue[i].packet
		p.queue[i].packet = nil
	}
	p.queue = p.queue[n:]
	if len(p.queue) == 0 {
		p.queue = nil
	}
	h.out.SendPackets(k, packets)
}

// startLocked makes sure that someone serves the queue; false after Close.
func (h *Hiding[K]) startLocked(k K, p *hiddenPeer) bool {
	if p.running {
		return true
	}
	h.gate.Lock()
	defer h.gate.Unlock()
	if h.closed {
		return false
	}
	p.running = true
	h.wg.Add(1)
	if h.server {
		pace := &pace{last: time.Now(), due: 1}
		go h.serve(p, func(now time.Time) bool { return h.even(k, p, pace, now) })
	} else {
		go h.serve(p, func(now time.Time) bool { return h.reply(k, p, now) })
	}
	return true
}

// serve calls step at every tick, with the peer locked, until it says that the
// work is over.
func (h *Hiding[K]) serve(p *hiddenPeer, step func(time.Time) bool) {
	defer h.wg.Done()
	tick := time.NewTicker(hideTick)
	defer tick.Stop()
	for {
		p.mu.Lock()
		over := step(time.Now())
		select {
		case <-h.done:
			over = true
		default:
		}
		if over {
			p.running = false
			p.queue = nil
		}
		p.mu.Unlock()
		if over {
			return
		}
		select {
		case <-h.done:
		case <-tick.C:
		}
	}
}

// pace is the server's side of one activity.
type pace struct {
	last time.Time
	due  float64
}

func (h *Hiding[K]) even(k K, p *hiddenPeer, c *pace, now time.Time) bool {
	queued := len(p.queue)
	if HideMode(p.mode.Load()) == HideOff {
		h.sendLocked(k, p, queued)
		return true
	}
	rate := hideRate
	if over := p.count - queued - hideSize(HideMode(p.mode.Load())); over > 0 {
		rate = max(rate*math.Pow(2, min(float64(over)/hideDouble, 10)), float64(queued)/hideWait.Seconds())
	}
	c.due += rate * min(now.Sub(c.last), 5*hideTick).Seconds()
	c.last = now
	places := int(c.due)
	c.due -= float64(places)
	n := min(places, queued)
	h.sendLocked(k, p, n)
	// Cover never goes faster than the even pace.
	covers := max(0, min(int(float64(places)*hideRate/rate)-n, min(p.budget, max(0, p.count-hideFew)*hideRamp)-p.spent))
	p.spent += covers
	for range covers {
		h.covers.Add(1)
		h.out.SendCover(k, true)
	}
	return queued == n && now.Sub(p.real) > hideTail
}

// reply is the device's side: at every tick it uses the places it has, for
// waiting packets first. A place stays open for one tick, so that the real reply
// to what arrived can take it; then it is filled with cover. Packets that found no
// place in time go out without one.
func (h *Hiding[K]) reply(k K, p *hiddenPeer, now time.Time) bool {
	off := HideMode(p.mode.Load()) == HideOff
	if off || now.Sub(p.arrived) > hideFlowing {
		h.sendLocked(k, p, len(p.queue))
	}
	n := min(p.due+p.fresh, len(p.queue))
	for n < len(p.queue) && now.Sub(p.queue[n].since) > hidePatient {
		n++
	}
	h.sendLocked(k, p, n)
	covers := max(0, p.due-n)
	p.due, p.fresh = p.fresh-max(0, min(p.fresh, n-p.due)), 0
	if off {
		p.due = 0
		return true
	}
	for range covers {
		h.covers.Add(1)
		h.out.SendCover(k, false)
	}
	return len(p.queue) == 0 && p.due == 0
}

// Close ends all work and forgets every peer.
func (h *Hiding[K]) Close() {
	if h == nil {
		return
	}
	h.gate.Lock()
	first := !h.closed
	h.closed = true
	h.gate.Unlock()
	if !first {
		return
	}
	close(h.done)
	h.wg.Wait()
	h.peers.Clear()
}
