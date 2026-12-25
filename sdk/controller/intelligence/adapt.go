// SPDX-License-Identifier: Apache-2.0

package intelligence

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// Round 4 of Chimera Intelligence:
//
//   - Thompson sampling: when Autopilot has a choice to make it draws each
//     transport's chance of success from what it knows, instead of always
//     taking the best average, so little-tried transports still get tried
//     and the brain learns which working transport is really best.
//   - Throughput: sustained download rates per transport and the best this
//     network has carried, so a speed cap (a flat ceiling far below the
//     network's best, with queues building) is recognised.
//   - Trends: round trips or loss creeping up over minutes are noticed before
//     they cross the thresholds that make Autopilot leave.
//   - Shape evolution: under traffic classification, a small population of
//     Morph padding and timing settings competes; settings that keep
//     connections alive longest are kept, mutated and remembered.

// Kinds added by round 4.
const (
	ThreatBandwidthCap = "bandwidth_cap"
	ThreatWorsening    = "getting_worse"
)

// PostureEvolve: Morph uses the shape Plan.Shape names.
const PostureEvolve = "evolving"

// ---------------------------------------------------------------- sampling

// SampleOrder returns the plan's transports in an order drawn from what
// Intelligence knows (Thompson sampling). Each transport's chance of
// success is drawn from its posterior, approximated as a normal around the
// plan's estimate with the spread its evidence allows; the transport cost
// is then taken off as in Plan. A draw of 0.5 gives exactly the plan's
// order, so a fixed random source keeps decisions reproducible.
func (e *Engine) SampleOrder(p Plan, rnd func() float64) []string {
	type drawn struct {
		name string
		v    float64
	}
	out := make([]drawn, 0, len(p.Order))
	for i, name := range p.Order {
		cost := 0.03 * float64(info(name).overhead)
		mean := math.Max(0, math.Min(1, p.Scores[i]+cost))
		n := 2.0
		if rs := e.model.Rungs[name]; rs != nil {
			n += rs.Success + rs.Failure
		}
		sd := math.Sqrt(mean * (1 - mean) / (n + 1))
		out = append(out, drawn{name, math.Max(0, math.Min(1, mean+normal(rnd)*sd)) - cost})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].v > out[j].v })
	names := make([]string, len(out))
	for i, d := range out {
		names[i] = d.name
	}
	return names
}

// normal turns a uniform draw into a standard normal one (inverse CDF).
func normal(rnd func() float64) float64 {
	u := 0.5
	if rnd != nil {
		u = math.Max(0.001, math.Min(0.999, rnd()))
	}
	return math.Sqrt2 * math.Erfinv(2*u-1)
}

// ---------------------------------------------------------------- throughput

const (
	busyKbps       = 400 // a sustained download, not probes and keepalives
	rateWindow     = 12  // samples kept (one per Autopilot tick)
	plateauSamples = 5   // flat busy samples that make a ceiling
	plateauSpread  = 0.2 // coefficient of variation allowed in a ceiling
	capRatio       = 3.0 // a ceiling this many times below the network's best
	capMinPeakKbps = 2000
	maxKbps        = 10e6
)

type rateStats struct {
	kbps    []float64
	busyRun int
	plateau float64 // current flat ceiling while busy (0: none)
}

// Throughput reports the traffic through the active transport over dt: the
// bytes received from and sent to the server.
func (e *Engine) Throughput(rung string, rxBytes, txBytes uint64, dt time.Duration) {
	if dt <= 0 || rung == "" {
		return
	}
	r := e.rates[rung]
	if r == nil {
		r = &rateStats{}
		e.rates[rung] = r
	}
	kbps := math.Min(maxKbps, float64(rxBytes)*8/1000/dt.Seconds())
	r.kbps = append(r.kbps, kbps)
	if len(r.kbps) > rateWindow {
		r.kbps = r.kbps[len(r.kbps)-rateWindow:]
	}
	if kbps < busyKbps {
		r.busyRun, r.plateau = 0, 0
		return
	}
	r.busyRun++
	if r.busyRun >= 3 {
		if m := mean(r.kbps[len(r.kbps)-3:]); m > e.stats(rung).PeakKbps {
			e.stats(rung).PeakKbps = m
		}
	}
	r.plateau = 0
	if r.busyRun >= plateauSamples {
		last := r.kbps[len(r.kbps)-plateauSamples:]
		if m := mean(last); m > 0 && stddev(last, m)/m <= plateauSpread {
			r.plateau = m
		}
	}
}

// Rate is the latest download rate seen on a transport, in kbit/s.
func (e *Engine) Rate(rung string) float64 {
	if r := e.rates[rung]; r != nil && len(r.kbps) > 0 {
		return r.kbps[len(r.kbps)-1]
	}
	return 0
}

// networkPeak is the best sustained download this network has carried on
// any transport, and the transport that carried it.
func (e *Engine) networkPeak() (float64, string) {
	best, on := 0.0, ""
	for _, r := range e.ladder {
		if rs := e.model.Rungs[r]; rs != nil && rs.PeakKbps > best {
			best, on = rs.PeakKbps, r
		}
	}
	return best, on
}

// bandwidthCap reads the active transport's download ceiling against the
// network's best. queued: the shaper's queue shows (round trips up, or
// probes lost).
func (e *Engine) bandwidthCap() (Hypothesis, bool) {
	r := e.rates[e.active]
	if e.active == "" || !e.works[e.active] || r == nil || r.plateau <= 0 {
		return Hypothesis{}, false
	}
	// Transports differ in speed by nature (QUIC in user space is slower
	// than direct UDP), so a ceiling is judged against the same transport's
	// own best first. Another transport's best counts only with the queue
	// evidence of a real speed limit.
	own := e.model.Rungs[e.active].PeakKbps
	peak, on := own, e.active
	if own < capMinPeakKbps || own < capRatio*r.plateau {
		peak, on = e.networkPeak()
		if peak < capMinPeakKbps || peak < capRatio*r.plateau {
			return Hypothesis{}, false
		}
	}
	conf := 0.45
	ev := []string{fmt.Sprintf("downloads over %s are held to about %s; this network has carried %s (on %s)", e.active, mbit(r.plateau), mbit(peak), on)}
	if on != e.active {
		conf = 0 // only queue evidence below can make this a reading
	}
	if l := e.live[e.active]; l != nil {
		n, loss, rtt := l.quality()
		base := e.model.Rungs[e.active].rttOr0()
		switch {
		case n >= minQualityObs && base > 0 && rtt >= 2*base && rtt >= base+40:
			conf = 0.75
			ev = append(ev, fmt.Sprintf("round trips rose from %.0f ms to %.0f ms while downloading: a queue is building at a speed limit", base, rtt))
		case n >= minQualityObs && loss >= 0.1:
			conf = 0.7
			ev = append(ev, fmt.Sprintf("%.0f%% of probes are lost while downloading: packets above a speed limit are dropped", loss*100))
		}
	}
	if conf == 0 {
		return Hypothesis{}, false
	}
	return Hypothesis{Kind: ThreatBandwidthCap, Confidence: conf, Evidence: ev}, true
}

// capEverywhere reports whether another transport was held to about the
// same ceiling this session: then the network itself is capped and
// switching transports does not help.
func (e *Engine) capEverywhere(ceiling float64) bool {
	for r, c := range e.capped {
		if r != e.active && c > 0 && math.Abs(c-ceiling) <= 0.3*math.Max(c, ceiling) {
			return true
		}
	}
	return false
}

func mbit(kbps float64) string {
	if kbps >= 1000 {
		return fmt.Sprintf("%.1f Mbit/s", kbps/1000)
	}
	return fmt.Sprintf("%.0f kbit/s", kbps)
}

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := 0.0
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

func stddev(v []float64, m float64) float64 {
	if len(v) < 2 {
		return 0
	}
	s := 0.0
	for _, x := range v {
		s += (x - m) * (x - m)
	}
	return math.Sqrt(s / float64(len(v)-1))
}

// ---------------------------------------------------------------- trends

const (
	trendWindow = 90 // probes (about three minutes)
	trendMin    = 45
)

// worsening looks for a steady rise in round trips, or in loss, on the
// active transport over the long probe history; a sudden jump is left to
// the throttling checks.
func (e *Engine) worsening() (Hypothesis, bool) {
	h := e.long[e.active]
	if e.active == "" || !e.works[e.active] || len(h) < trendMin {
		return Hypothesis{}, false
	}
	third := len(h) / 3
	first, last := h[:third], h[len(h)-third:]
	okFirst, lossFirst := split(first)
	okLast, lossLast := split(last)
	minutes := float64(len(h)) * 2 / 60 // one probe per two-second tick
	if lossLast-lossFirst >= 0.15 && lossLast < 0.25 {
		return Hypothesis{Kind: ThreatWorsening, Confidence: 0.5, Evidence: []string{
			fmt.Sprintf("probe loss on %s rose from %.0f%% to %.0f%% over the last %.0f minutes", e.active, lossFirst*100, lossLast*100, minutes)}}, true
	}
	if len(okFirst) < 5 || len(okLast) < 5 {
		return Hypothesis{}, false
	}
	a, b := median(okFirst), median(okLast)
	if b < 1.4*a || b-a < 25 {
		return Hypothesis{}, false
	}
	// A steady climb, not one step: the median rises from each quarter of
	// the history to the next by a fair share of the whole rise.
	if !steady(h, b-a) {
		return Hypothesis{}, false
	}
	return Hypothesis{Kind: ThreatWorsening, Confidence: 0.5, Evidence: []string{
		fmt.Sprintf("round trips on %s rose steadily from %.0f ms to %.0f ms over the last %.0f minutes", e.active, a, b, minutes)}}, true
}

func split(v []float64) (ok []float64, loss float64) {
	for _, x := range v {
		if !math.IsNaN(x) {
			ok = append(ok, x)
		}
	}
	if len(v) == 0 {
		return nil, 0
	}
	return ok, 1 - float64(len(ok))/float64(len(v))
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return s[len(s)/2]
}

// steady reports whether the median of each quarter of h rises over the
// previous one by at least a tenth of rise.
func steady(h []float64, rise float64) bool {
	q := len(h) / 4
	prev := math.Inf(-1)
	for k := 0; k < 4; k++ {
		ok, _ := split(h[k*q : (k+1)*q])
		if len(ok) < 3 {
			return false
		}
		m := median(ok)
		if k > 0 && m-prev < 0.1*rise {
			return false
		}
		prev = m
	}
	return true
}

// ---------------------------------------------------------------- shapes

// Shape is one Morph traffic shape: the padding profile (Morph's
// ShapingProfile: 0 legacy, 1 balanced, 2 performance, 3 diversity) and the
// timing jitter and gap in microseconds. All three are sender-side
// settings that need nothing from the server.
type Shape struct {
	Profile  uint32 `json:"p"`
	JitterUS uint32 `json:"j"`
	GapUS    uint32 `json:"g"`
}

// ShapeStats is a shape's record on one network: trials it survived and
// trials that ended in a cut or a degradation.
type ShapeStats struct {
	Shape
	Survived float64 `json:"s,omitempty"`
	Failed   float64 `json:"f,omitempty"`
}

const (
	shapeBalanced, shapeDiversity = 1, 3
	maxShapes                     = 6
	maxJitterUS, maxGapUS         = 2000, 5000
	// ShapeTrial is how long a shape must keep a connection alive and
	// undegraded to count as having survived.
	ShapeTrial = 3 * time.Minute
	// shapeCalm ends evolution after this long without pressure.
	shapeCalm = 5 * time.Minute
)

var seedShapes = []Shape{{shapeDiversity, 800, 1000}, {shapeBalanced, 400, 500}, {shapeDiversity, 1600, 3000}}

// String describes a shape for people.
func (s Shape) String() string {
	name := map[uint32]string{0: "standard", 1: "balanced", 2: "light", 3: "maximum"}[s.Profile]
	return fmt.Sprintf("%s padding, %.1f ms jitter, %.1f ms gap", name, float64(s.JitterUS)/1000, float64(s.GapUS)/1000)
}

func (s Shape) valid() bool {
	return s.Profile <= shapeDiversity && s.JitterUS <= maxJitterUS && s.GapUS <= maxGapUS
}

// shapePressure is how strongly the readings point at traffic
// classification, which a different traffic shape can escape.
func shapePressure(a Assessment) float64 {
	capped := false
	for _, h := range a.Hypotheses {
		capped = capped || (h.Kind == ThreatBandwidthCap && h.Confidence >= 0.6)
	}
	p := 0.0
	for _, h := range a.Hypotheses {
		switch h.Kind {
		case ThreatDeepInspect, ThreatWorsening:
			p = math.Max(p, h.Confidence)
		case ThreatThrottling:
			if !capped { // no shape escapes a speed limit
				p = math.Max(p, h.Confidence)
			}
		}
	}
	return p
}

// ShapeTick runs shape evolution; the brain calls it once per observation
// with the current reading. It returns true when the shape in use changed.
func (e *Engine) ShapeTick(now time.Time, a Assessment, rnd func() float64) bool {
	pressed := shapePressure(a) >= 0.5
	if pressed {
		e.lastPressure = now
	}
	if e.shape == nil {
		// Start only while the transport in use is under pressure, not
		// because the one just left was.
		if !pressed || e.active == "" || !e.works[e.active] {
			return false
		}
		e.startShape(now, rnd)
		return true
	}
	if now.Sub(e.lastPressure) >= shapeCalm {
		e.shape = nil // the pressure is gone: back to the profile's own shape
		return true
	}
	if e.works[e.active] && now.Sub(e.shapeSince) >= ShapeTrial {
		e.shapeRecord().Survived++
		prev := *e.shape
		e.startShape(now, rnd)
		return *e.shape != prev
	}
	return false
}

// ShapeFailed ends the current trial: the connection was cut or degraded
// while the shape was in use.
func (e *Engine) shapeFailed() {
	if e.shape == nil {
		return
	}
	e.shapeRecord().Failed++
	e.shape = nil // the next tick picks again (possibly a mutation)
}

func (e *Engine) shapeRecord() *ShapeStats {
	for i := range e.model.Shapes {
		if e.model.Shapes[i].Shape == *e.shape {
			return &e.model.Shapes[i]
		}
	}
	e.model.Shapes = append(e.model.Shapes, ShapeStats{Shape: *e.shape})
	return &e.model.Shapes[len(e.model.Shapes)-1]
}

// startShape picks the next shape: Thompson sampling over the shapes this
// network has seen (seeded with three), and now and then a mutation of the
// best one, which replaces the worst when the population is full.
func (e *Engine) startShape(now time.Time, rnd func() float64) {
	for _, s := range seedShapes {
		if len(e.model.Shapes) >= 3 {
			break
		}
		if !e.knownShape(s) {
			e.model.Shapes = append(e.model.Shapes, ShapeStats{Shape: s})
		}
	}
	bestDraw, best := -1.0, 0
	bestMean, parent := -1.0, 0
	for i, s := range e.model.Shapes {
		alpha, beta := s.Survived+1, s.Failed+1
		m := alpha / (alpha + beta)
		d := m + normal(rnd)*math.Sqrt(alpha*beta/((alpha+beta)*(alpha+beta)*(alpha+beta+1)))
		if d > bestDraw {
			bestDraw, best = d, i
		}
		if m > bestMean {
			bestMean, parent = m, i
		}
	}
	pick := e.model.Shapes[best].Shape
	if rnd != nil && (rnd() < 0.25 || bestDraw < 0.4) {
		child := mutate(e.model.Shapes[parent].Shape, rnd)
		if !e.knownShape(child) {
			if len(e.model.Shapes) >= maxShapes {
				worst := 0
				for i, s := range e.model.Shapes {
					if (s.Survived+1)/(s.Survived+s.Failed+2) < (e.model.Shapes[worst].Survived+1)/(e.model.Shapes[worst].Survived+e.model.Shapes[worst].Failed+2) {
						worst = i
					}
				}
				e.model.Shapes = append(e.model.Shapes[:worst], e.model.Shapes[worst+1:]...)
			}
			e.model.Shapes = append(e.model.Shapes, ShapeStats{Shape: child})
		}
		pick = child
	}
	e.shape, e.shapeSince = &pick, now
}

func (e *Engine) knownShape(s Shape) bool {
	for _, x := range e.model.Shapes {
		if x.Shape == s {
			return true
		}
	}
	return false
}

// mutate varies a shape: jitter scaled by a half to double, the gap moved
// by up to 1.5 ms, and sometimes the other padding profile.
func mutate(s Shape, rnd func() float64) Shape {
	j := float64(s.JitterUS) * math.Pow(2, 2*rnd()-1)
	s.JitterUS = uint32(math.Max(100, math.Min(maxJitterUS, math.Round(j/50)*50)))
	g := float64(s.GapUS) + (rnd()*2-1)*1500
	s.GapUS = uint32(math.Max(0, math.Min(maxGapUS, math.Round(g/250)*250)))
	if rnd() < 0.3 {
		if s.Profile == shapeDiversity {
			s.Profile = shapeBalanced
		} else {
			s.Profile = shapeDiversity
		}
	}
	return s
}

// Shape returns the shape in use while evolving, and how it has fared on
// this network.
func (e *Engine) Shape() (Shape, ShapeStats, bool) {
	if e.shape == nil {
		return Shape{}, ShapeStats{}, false
	}
	for _, s := range e.model.Shapes {
		if s.Shape == *e.shape {
			return *e.shape, s, true
		}
	}
	return *e.shape, ShapeStats{Shape: *e.shape}, true
}
