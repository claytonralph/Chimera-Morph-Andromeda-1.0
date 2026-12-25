// SPDX-License-Identifier: Apache-2.0

package autopilot

import (
	"encoding/json"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/intelligence"
)

// episode is a stretch without a working connection. Its failures are only
// held against transports once something works again and it is clear that the
// server itself was not away.
type episode struct {
	open      bool
	before    *intelligence.Model // what was known when it began
	failed    map[string]bool     // transports that failed during it
	serverTCP string              // latest plain TCP check of the server during it
	outage    bool                // every transport failed and the server did not answer at all
}

// enter starts on a network: whatever was learned there before is recalled,
// and nothing carries over from another network.
func (b *Brain) enter(mem Memory, network string) {
	b.mem, b.netKey = mem, network
	b.rungs, b.worked, b.proven = map[string]*rungState{}, map[string]bool{}, map[string]bool{}
	for _, n := range b.names {
		b.rungs[n] = &rungState{}
	}
	var remembered *intelligence.Model
	if mem != nil && network != "" {
		if raw, ok := mem.Recall(network); ok {
			var m intelligence.Model
			if json.Unmarshal(raw, &m) == nil {
				remembered = &m
			}
		}
	}
	b.intel = intelligence.NewEngine(b.names, remembered)
	b.serverTCP, b.remembered = "", ""
	b.established, b.healthy, b.waiting, b.offline = false, false, false, false
	b.hedged, b.hedging, b.clean = false, false, false
	b.trial, b.returnTo, b.directTrials = false, "", 0
	b.onSpare, b.spareTries = false, 0
	b.stableSince, b.savedAt, b.alertUntil = time.Time{}, time.Time{}, time.Time{}
	b.rotationSince, b.timerCheck, b.checkGap = time.Time{}, false, b.cfg.TimerCheckAfter
	b.episode = episode{}
	b.beginEpisode()
	b.refresh()
}

// NetworkChanged reports that the device joined another network. What was
// learned is saved under the old one, and the session starts afresh with what
// is known about the new one. Carry out the decision it returns.
func (b *Brain) NetworkChanged(now time.Time, mem Memory, network string) Decision {
	b.Close()
	b.enter(mem, network)
	d := b.Start(now)
	d.Reason = "joined another network: " + d.Reason
	b.lastReason = d.Reason
	return d
}

// Close saves what this session learned about the network.
func (b *Brain) Close() {
	if b.mem != nil && b.netKey != "" && len(b.worked) != 0 {
		b.remember()
	}
}

func (b *Brain) beginEpisode() {
	if !b.episode.open {
		b.episode = episode{open: true, before: b.intel.Model(), failed: map[string]bool{}}
	}
}

func (b *Brain) failed(rung string) {
	if b.episode.open {
		b.episode.failed[rung] = true
		b.judge()
	}
}

func (b *Brain) judge() {
	switch b.episode.serverTCP {
	case "refused", "timeout", "unreachable":
		if len(b.episode.failed) >= len(b.names) {
			b.episode.outage = true
		}
	}
}

// diagEvery is how often a session with nothing left to try looks again: soon
// when the server seems to be away, so its return is noticed.
func (b *Brain) diagEvery() time.Duration {
	if b.episode.outage {
		return 12 * time.Second
	}
	return time.Minute
}

func (b *Brain) diagnosed(now time.Time, d intelligence.Diagnosis) {
	if !b.episode.open || !d.LocalNetwork || d.ServerTCP == "" {
		return
	}
	b.episode.serverTCP = d.ServerTCP
	b.judge()
	if b.episode.outage && d.ServerTCP == "open" {
		b.forgive(now)
		b.lastReason = "the server answers again"
	}
}

// settle closes an episode: something carries traffic again.
func (b *Brain) settle(now time.Time) {
	if b.episode.open && b.episode.outage {
		b.forgive(now)
	}
	b.episode = episode{}
}

// forgive undoes what an outage of the server taught: every transport failed
// at once and the server did not answer, so the network blocked nothing in
// particular. Transports that worked here before may be tried at once.
func (b *Brain) forgive(now time.Time) {
	b.intel.Forgive(b.episode.before)
	for n := range b.worked {
		*b.rungs[n] = rungState{}
	}
	b.episode.outage, b.episode.failed = false, map[string]bool{}
	b.episode.before = b.intel.Model()
	b.refresh()
}

// cool takes a transport out of play for a while, longer each time it fails.
func (b *Brain) cool(rung string, now time.Time) {
	rs := b.rungs[rung]
	if rs == nil {
		return
	}
	rs.failures++
	backoff := b.cfg.BackoffBase << (rs.failures - 1)
	if backoff > b.cfg.BackoffMax || backoff <= 0 {
		backoff = b.cfg.BackoffMax
	}
	rs.backoffUntil = now.Add(b.jitter(backoff, 0.2))
}

// cut reports silence that is too long for a direct path that was losing
// almost nothing. A false alarm is cheap there: direct UDP stays in the race.
func (b *Brain) cut(now time.Time) bool {
	return b.cur == RungDirect && b.clean && b.cfg.DirectEndpoints > 1 && !b.lastRxAt.IsZero() &&
		now.Sub(b.lastRxAt) > b.cfg.QuietLimit
}

func (b *Brain) canHedge(now time.Time) bool {
	return !b.hedged && !b.trial && len(b.carriers(now)) != 0
}

// carriers are the carriers to race now, most promising first.
func (b *Brain) carriers(now time.Time) []string {
	var out []string
	for _, n := range b.plan.Order {
		if n != RungDirect && b.eligible(n, now) && len(out) < b.cfg.RaceCandidates {
			out = append(out, n)
		}
	}
	return out
}

// hedge races the carriers while direct UDP keeps trying on its next port.
func (b *Brain) hedge(now time.Time, reason string) Decision {
	b.hedged, b.hedging = true, true
	if b.cfg.DirectEndpoints > 1 {
		b.spareTries = 1
	}
	b.trialWant, b.trialReady = "", ""
	race := b.carriers(now)
	b.lastReason = reason + "; racing it against the other transports"
	return Decision{Switch: true, To: race[0], Race: race, WithDirect: true, Diagnose: true, Reason: b.lastReason}
}
