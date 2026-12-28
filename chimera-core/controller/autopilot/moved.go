// SPDX-License-Identifier: Apache-2.0

package autopilot

import "time"

// Settled reports that the active transport carries traffic and nothing is
// being tried out: silence now means that it broke.
func (b *Brain) Settled() bool { return b.established && !b.trial && !b.waiting && !b.offline }

// Starting reports that a transport was chosen but has carried nothing yet.
func (b *Brain) Starting() bool {
	return !b.established && !b.trial && !b.waiting && !b.offline && !b.hedging && b.cur != ""
}

// Waiting reports that every transport failed lately and none is due yet. The
// one in use may be dead; a connection that opens meanwhile is worth a move.
func (b *Brain) Waiting() bool { return b.waiting && !b.offline }

// Trying reports a trial of a cheaper transport on the live tunnel.
func (b *Brain) Trying() bool { return b.trial && !b.established }

// RTT is the median round trip on the active transport, or zero.
func (b *Brain) RTT() time.Duration {
	_, _, rtt := b.intel.Quality(b.cur)
	return rtt
}

// Moved records that the caller moved the tunnel by itself: the active
// transport went silent, and traffic was seen to arrive over another
// connection that was ready. nextPort: still direct UDP, on another endpoint.
func (b *Brain) Moved(now time.Time, to string, nextPort bool) {
	from := b.cur
	if b.established {
		life := time.Duration(0)
		if !b.firstRxAt.IsZero() && b.lastRxAt.After(b.firstRxAt) {
			life = b.lastRxAt.Sub(b.firstRxAt)
		}
		b.beginEpisode()
		b.intel.Died(from, life)
	} else {
		b.intel.NeverConnected(from)
	}
	b.failed(from)
	b.trial, b.returnTo, b.trialWant, b.trialReady = false, "", "", ""
	b.hedged, b.hedging = false, false
	if to != from {
		b.cool(from, now)
		b.switches++
		b.onSpare, b.spareTries = false, 0
	}
	b.stableSince = time.Time{}
	b.cur = to
	b.established = false
	b.pendingRotate = nextPort
	b.lastReason = from + " went silent: moved to " + to + ", which was ready"
	if nextPort {
		b.lastReason = "direct went silent: moved to the next port"
	}
	b.Activated(now)
	b.refresh()
}
