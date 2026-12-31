// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"chimera.dev/chimeraapp/internal/processresources"
	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
	"chimera.dev/contracts"
	"chimera.dev/enduranceanalysis"
	"chimera.dev/resourcemonitor"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Reports exclude raw profiles, keys, endpoint addresses and backend log text.
type enduranceSample struct {
	Time                 time.Time `json:"time_utc"`
	ElapsedMS            int64     `json:"elapsed_ms"`
	Active               bool      `json:"active"`
	Authenticated        bool      `json:"recent_handshake"`
	State                string    `json:"state"`
	Carrier              string    `json:"carrier"`
	Rx                   uint64    `json:"rx_bytes"`
	Tx                   uint64    `json:"tx_bytes"`
	Handshake            int64     `json:"handshake_unix"`
	Inbound              uint64    `json:"core_inbound_packets"`
	Outbound             uint64    `json:"core_outbound_packets"`
	WriteErrors          uint64    `json:"core_inbound_write_errors"`
	Uncertain            uint64    `json:"core_inbound_uncertain_packets"`
	Dropped              uint64    `json:"core_dropped_packets"`
	Heap                 uint64    `json:"heap_bytes"`
	Goroutines           int       `json:"goroutines"`
	OpenHandles          *uint64   `json:"process_open_handles,omitempty"`
	Probe                string    `json:"probe"`
	ProbeMS              int64     `json:"probe_ms"`
	NetworkFingerprint   string    `json:"local_network_fingerprint,omitempty"`
	GapMS                int64     `json:"sample_gap_ms"`
	CarrierAuthenticated bool      `json:"carrier_authenticated_evidence"`
	CarrierStopped       bool      `json:"carrier_stopped_unexpectedly"`
}
type enduranceSummary struct {
	Schema             string    `json:"schema"`
	Running            bool      `json:"running"`
	Reason             string    `json:"reason"`
	Started            time.Time `json:"started_utc"`
	ElapsedMS          int64     `json:"elapsed_ms"`
	ProbeEnabled       bool      `json:"probe_enabled"`
	Samples            int       `json:"samples"`
	Success            int       `json:"probe_success"`
	Failed             int       `json:"probe_failed"`
	Skipped            int       `json:"probe_skipped"`
	NetworkChanges     int       `json:"local_network_changes"`
	NetworkUnavailable int       `json:"local_network_unavailable_samples"`
	Outages            int       `json:"observed_probe_failure_streaks"`
	Recoveries         int       `json:"observed_probe_recoveries"`
	LongestGapMS       int64     `json:"longest_sample_gap_ms"`
	LatencyCount       int       `json:"successful_exchange_count"`
	LatencyMinMS       int64     `json:"exchange_min_ms"`
	LatencyMaxMS       int64     `json:"exchange_max_ms"`
	LatencyMeanMS      float64   `json:"exchange_mean_ms"`
	LatencyP50MS       int64     `json:"exchange_p50_ms"`
	LatencyP95MS       int64     `json:"exchange_p95_ms"`
	CheckpointFailures int       `json:"checkpoint_failures"`
	LastCheckpoint     time.Time `json:"last_checkpoint_utc"`
	Scope              string    `json:"scope"`
	Directory          string    `json:"directory"`
	Error              string    `json:"error,omitempty"`
}
type enduranceRecorder struct {
	mu                 sync.Mutex
	summary            enduranceSummary
	cancel             context.CancelFunc
	done               chan struct{}
	status             func() contracts.Status
	probe              func(context.Context) (string, int64)
	base               string
	network            func([]byte) (string, bool)
	interval, duration time.Duration
	checkpointInterval time.Duration
	latencies          []int64
	target             netip.Addr // the server's tunnel address, from the connected profile
}

// defaultEnduranceTarget is the server's tunnel address in the setup
// script's network, used until a profile names another.
var defaultEnduranceTarget = netip.MustParseAddr("10.203.71.1")

// setTarget records the server's tunnel address of the connected profile.
func (e *enduranceRecorder) setTarget(a netip.Addr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.target = a
}

func (e *enduranceRecorder) currentTarget() netip.Addr {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.target.IsValid() {
		return defaultEnduranceTarget
	}
	return e.target
}

// enduranceTargetFor finds the server's tunnel address in a profile: the
// post-quantum exchange address, else the VPN DNS server (both are the
// server's own tunnel address in setup profiles).
func enduranceTargetFor(profile string) netip.Addr {
	a, _ := profileServerAddress(profile)
	return a
}

// profileServerAddress reports the server's tunnel address a profile names,
// and whether it names one.
func profileServerAddress(profile string) (netip.Addr, bool) {
	var dns netip.Addr
	for _, line := range strings.Split(profile, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "pqcontrol":
			if ap, err := netip.ParseAddrPort(strings.TrimSpace(v)); err == nil && ap.Addr().Is4() {
				return ap.Addr(), true
			}
		case "dns":
			first, _, _ := strings.Cut(v, ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(first)); err == nil && a.Is4() && a.IsPrivate() && !dns.IsValid() {
				dns = a
			}
		}
	}
	if dns.IsValid() {
		return dns, true
	}
	return defaultEnduranceTarget, false
}

// enduranceProbes reports whether a profile's endurance test can probe the
// server: the dedicated endurance profile, or any profile that names the
// server's tunnel address (every profile from chimera-setup.sh).
func enduranceProbes(profile string) bool {
	_, named := profileServerAddress(profile)
	return named || dedicatedProfile(profile)
}

func newEnduranceRecorder(status func() contracts.Status, base string) *enduranceRecorder {
	e := &enduranceRecorder{status: status, base: base, interval: 5 * time.Second, duration: 24 * time.Hour, checkpointInterval: time.Minute, network: networkFingerprint}
	e.probe = func(ctx context.Context) (string, int64) { return tunnelProbe(ctx, e.currentTarget()) }
	return e
}
func (e *enduranceRecorder) snapshot() enduranceSummary {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.summaryLocked()
}

// Successful TCP nonce exchange durations only; not packet RTT or link jitter.
func (e *enduranceRecorder) summaryLocked() enduranceSummary {
	s := e.summary
	if len(e.latencies) == 0 {
		return s
	}
	sorted := append([]int64(nil), e.latencies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	var total float64
	for _, v := range sorted {
		total += float64(v)
	}
	n := len(sorted)
	s.LatencyCount = n
	s.LatencyMinMS = sorted[0]
	s.LatencyMaxMS = sorted[n-1]
	s.LatencyMeanMS = total / float64(n)
	s.LatencyP50MS = sorted[(n*50+99)/100-1]
	s.LatencyP95MS = sorted[(n*95+99)/100-1]
	return s
}
func (e *enduranceRecorder) start(probeEnabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.summary.Running {
		return errors.New("endurance recording already running")
	}
	base := e.base
	if base == "" {
		d, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		base = filepath.Join(d, "Chimera-Endurance")
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(base, "session-")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "samples.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	var networkKey [32]byte
	if _, err := rand.Read(networkKey[:]); err != nil {
		f.Close()
		os.Remove(filepath.Join(dir, "samples.jsonl"))
		os.Remove(dir)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), e.duration)
	e.cancel = cancel
	e.done = make(chan struct{})
	e.latencies = nil
	e.summary = enduranceSummary{Schema: "rc9-debug1", Scope: "Split-tunnel nonce samples; not continuous uptime, full-tunnel, leak or internet route qualification", Running: true, Started: time.Now().UTC(), Directory: dir, Reason: "recording", ProbeEnabled: probeEnabled}
	done := e.done
	go func() { defer cancel(); e.run(ctx, f, done, probeEnabled, networkKey[:]) }()
	return nil
}
func (e *enduranceRecorder) run(ctx context.Context, f *os.File, done chan struct{}, enabled bool, networkKey []byte) {
	defer close(done)
	start := time.Now()
	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	var previous time.Time
	var previousNetwork string
	var outage bool
	var lastCheckpoint time.Time
	reason := "stopped"
	var failure error
	defer func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && reason == "stopped" {
			reason = "duration_complete"
		}
		_ = f.Close()
		e.mu.Lock()
		defer e.mu.Unlock()
		e.summary.Running = false
		e.summary.Reason = reason
		e.summary.ElapsedMS = time.Since(start).Milliseconds()
		if failure != nil {
			e.summary.Error = "sample write or sync failed"
		}
		// A final archive replaces the last complete checkpoint atomically.
		if err := e.writeCheckpointLocked(false); err != nil {
			e.summary.CheckpointFailures++
			if e.summary.Error == "" {
				e.summary.Error = "automatic ZIP export failed; previous checkpoint retained"
			}
		}
		b, _ := json.MarshalIndent(e.summaryLocked(), "", "  ")
		if err := atomicReportWrite(filepath.Join(e.summary.Directory, "summary.json"), b); err != nil && e.summary.Error == "" {
			e.summary.Error = "summary write failed"
		}
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		s := e.status()
		gauges := processresources.Read(1, time.Since(start))
		x := enduranceSample{Time: time.Now().UTC(), ElapsedMS: time.Since(start).Milliseconds(), Active: s.Active, Authenticated: s.Connected, State: s.ConnectionState, Carrier: s.Carrier.Mode, Rx: s.RxBytes, Tx: s.TxBytes, Handshake: s.LastHandshakeUnix, Inbound: s.CoreInboundPackets, Outbound: s.CoreOutboundPackets, WriteErrors: s.CoreInboundWriteErrors, Uncertain: s.CoreInboundUncertainPackets, Dropped: s.CoreDroppedPackets, Heap: gauges.Gauges[resourcemonitor.HeapBytes].Value, Goroutines: int(gauges.Gauges[resourcemonitor.Goroutines].Value), Probe: "skipped"}
		x.OpenHandles = processresources.HandleCount(gauges)
		x.CarrierAuthenticated = s.Carrier.AuthenticatedEvidence
		x.CarrierStopped = s.Carrier.StoppedUnexpectedly
		if e.network != nil {
			if fp, ok := e.network(networkKey); ok {
				x.NetworkFingerprint = fp
			}
		}
		now := time.Now()
		if !previous.IsZero() {
			x.GapMS = now.Sub(previous).Milliseconds()
		}
		previous = now
		if enabled {
			if s.Active {
				x.Probe, x.ProbeMS = e.probe(ctx)
			} else {
				x.Probe = "tunnel_inactive"
			}
		}
		if ctx.Err() != nil {
			return
		}
		e.mu.Lock()
		err := json.NewEncoder(f).Encode(x)
		if err == nil {
			err = f.Sync()
		}
		if err == nil {
			e.summary.Samples++
			if x.NetworkFingerprint == "" {
				e.summary.NetworkUnavailable++
			} else {
				if previousNetwork != "" && previousNetwork != x.NetworkFingerprint {
					e.summary.NetworkChanges++
				}
				previousNetwork = x.NetworkFingerprint
			}
			if x.GapMS > e.summary.LongestGapMS {
				e.summary.LongestGapMS = x.GapMS
			}
			e.summary.ElapsedMS = time.Since(start).Milliseconds()
			switch x.Probe {
			case "ok":
				e.summary.Success++
				if x.ProbeMS >= 0 {
					e.latencies = append(e.latencies, x.ProbeMS)
				}
				if outage {
					e.summary.Recoveries++
					outage = false
				}
			case "skipped":
				e.summary.Skipped++
			default:
				e.summary.Failed++
				if !outage {
					e.summary.Outages++
					outage = true
				}
			}
			if lastCheckpoint.IsZero() || time.Since(lastCheckpoint) >= e.checkpointInterval {
				lastCheckpoint = time.Now()
				if err := e.writeCheckpointLocked(true); err != nil {
					e.summary.CheckpointFailures++
				}
			}
		}
		e.mu.Unlock()
		if err != nil {
			reason = "write_failed"
			failure = err
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (e *enduranceRecorder) stop() {
	e.mu.Lock()
	cancel, done := e.cancel, e.done
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}
func (e *enduranceRecorder) archive() ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.archiveLocked()
}
func (e *enduranceRecorder) archiveLocked() ([]byte, error) {
	if e.summary.Directory == "" {
		return nil, errors.New("no recording yet")
	}
	f, err := os.Open(filepath.Join(e.summary.Directory, "samples.jsonl"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, err := z.Create("samples.jsonl")
	if err != nil {
		return nil, err
	}
	if _, err = io.Copy(w, f); err != nil {
		return nil, err
	}
	w, err = z.Create("summary.json")
	if err != nil {
		return nil, err
	}
	redacted := e.summaryLocked()
	redacted.Directory = ""
	if err = json.NewEncoder(w).Encode(redacted); err != nil {
		return nil, err
	}
	// The analyser judges the recording itself: gaps, outages and
	// recoveries, latency percentiles and resource trends.
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	report, aerr := enduranceanalysis.Analyse(f, e.analysisPolicy())
	w, err = z.Create("analysis.json")
	if err != nil {
		return nil, err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if aerr != nil {
		err = enc.Encode(map[string]string{"error": aerr.Error()})
	} else {
		err = enc.Encode(report)
	}
	if err != nil {
		return nil, err
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// analysisPolicy sets the analyser's pass criteria from the recorder's own
// schedule: a gap of three sample intervals is a gap, and a full run needs
// most of its planned samples.
func (e *enduranceRecorder) analysisPolicy() enduranceanalysis.Policy {
	interval := e.interval.Milliseconds()
	if interval <= 0 {
		interval = 1
	}
	planned := int(e.duration / max(e.interval, time.Millisecond))
	return enduranceanalysis.Policy{
		MinSamples:      max(1, planned*9/10),
		MinSpanMS:       e.duration.Milliseconds() * 9 / 10,
		MaxGapMS:        3 * interval,
		MaxLatencyP95MS: 5000,
		MaxFailures:     max(1, planned/20),
		MaxSkipped:      max(1, planned/20),
	}
}

// Keep a usable ZIP even if the process dies before orderly completion.
// A checkpoint is explicitly marked as an incomplete observation.
func (e *enduranceRecorder) writeCheckpointLocked(inProgress bool) error {
	previous := e.summary.LastCheckpoint
	e.summary.LastCheckpoint = time.Now().UTC()
	originalReason := e.summary.Reason
	if inProgress {
		e.summary.Reason = "recording_checkpoint"
	}
	b, err := e.archiveLocked()
	e.summary.Reason = originalReason
	if err == nil {
		err = atomicReportWrite(filepath.Join(e.summary.Directory, "chimera-endurance.zip"), b)
	}
	if err != nil {
		e.summary.LastCheckpoint = previous
	}
	return err
}

// The temporary file lives in the same directory. Never truncate a prior report.
func atomicReportWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".report-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	return moveIntoPlace(name, path)
}

// Direct, source-bound TCP nonce exchange with our dedicated tunnel-only peer.
// tunnelProbe asks the server's endurance responder, through the tunnel,
// to echo a nonce. The route to the server's tunnel address picks the
// tunnel and this device's own tunnel address.
func tunnelProbe(ctx context.Context, target netip.Addr) (string, int64) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		return "random_error", 0
	}
	nonce := hex.EncodeToString(n[:])
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(target, 18444).String())
	if err != nil {
		return "dial_failed", time.Since(start).Milliseconds()
	}
	defer c.Close()
	_ = c.SetDeadline(start.Add(3 * time.Second))
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err = io.WriteString(c, nonce); err != nil {
		return "write_failed", time.Since(start).Milliseconds()
	}
	out := make([]byte, len(nonce))
	if _, err = io.ReadFull(c, out); err != nil {
		return "read_failed", time.Since(start).Milliseconds()
	}
	if string(out) != nonce {
		return "invalid_reply", time.Since(start).Milliseconds()
	}
	return "ok", time.Since(start).Milliseconds()
}
func dedicatedProfile(text string) bool {
	c, err := profilecompat.ParseConfig(text)
	if err != nil {
		return false
	}
	return c.Interface.AutoRoutes && len(c.Interface.Addresses) == 1 && c.Interface.Addresses[0].String() == "10.203.71.2/24" && len(c.Peers) == 1 && len(c.Peers[0].AllowedIPs) == 1 && c.Peers[0].AllowedIPs[0].String() == "10.203.71.1/32"
}
func (a *appServer) enduranceStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, a.endurance.snapshot())
}
func (a *appServer) enduranceExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	b, err := a.endurance.archive()
	if err != nil {
		http.Error(w, "report unavailable", http.StatusConflict)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=chimera-endurance.zip")
	_, _ = w.Write(b)
}
