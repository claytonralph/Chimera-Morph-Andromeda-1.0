// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// On Windows the probe uses the system ICMP service (IcmpSendEcho), which
// needs no raw socket and no administrator rights. Each echo runs on its own
// goroutine with its own handle. Several can be under way: the watch for a
// dead path asks four times a second, and one lost echo that kept the others
// from being sent would look like four unanswered ones.
var (
	iphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreate    = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho  = iphlpapi.NewProc("IcmpSendEcho")
	procIcmpCloseHndl = iphlpapi.NewProc("IcmpCloseHandle")
)

type autopilotProbe struct {
	target   netip.Addr
	inFlight atomic.Int32
	closed   atomic.Bool
	via      *tunnelInTunnel // with a second server: the way to the first

	mu   sync.Mutex
	done []autopilotProbeResult
}

const (
	autopilotProbesInFlight = 12
	autopilotProbeTimeoutMs = 2000
)

func (p *autopilotProbe) finish(r autopilotProbeResult) {
	p.mu.Lock()
	if len(p.done) < 64 {
		p.done = append(p.done, r)
	}
	p.mu.Unlock()
}

// results returns the probes completed since the last call.
func (p *autopilotProbe) results() []autopilotProbeResult {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.done
	p.done = nil
	return out
}

func (p *autopilotProbe) send() {
	if p == nil || !p.target.Is4() || p.closed.Load() {
		return
	}
	if p.via != nil {
		p.via.ping(p.finish)
		return
	}
	if procIcmpCreate.Find() != nil || p.inFlight.Add(1) > autopilotProbesInFlight {
		p.inFlight.Add(-1)
		return
	}
	a := p.target.As4()
	dest := uint32(a[0]) | uint32(a[1])<<8 | uint32(a[2])<<16 | uint32(a[3])<<24 // IPAddr is network order in memory
	go func() {
		defer p.inFlight.Add(-1)
		handle, _, _ := procIcmpCreate.Call()
		if handle == 0 || handle == uintptr(windows.InvalidHandle) {
			return
		}
		defer procIcmpCloseHndl.Call(handle)
		payload := []byte("chimera!")
		reply := make([]byte, 64+len(payload)+8) // ICMP_ECHO_REPLY + payload + error space
		n, _, _ := procIcmpSendEcho.Call(handle, uintptr(dest),
			uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), 0,
			uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), autopilotProbeTimeoutMs)
		// ICMP_ECHO_REPLY: Address (4), Status (4), RoundTripTime ms (4).
		status := uint32(reply[4]) | uint32(reply[5])<<8 | uint32(reply[6])<<16 | uint32(reply[7])<<24
		rtt := uint32(reply[8]) | uint32(reply[9])<<8 | uint32(reply[10])<<16 | uint32(reply[11])<<24
		if n > 0 && status == 0 {
			p.finish(autopilotProbeResult{rtt: time.Duration(rtt) * time.Millisecond})
		} else {
			p.finish(autopilotProbeResult{lost: true})
		}
	}()
}

func (p *autopilotProbe) close() {
	if p != nil {
		p.closed.Store(true) // echoes under way end by themselves within two seconds
	}
}
