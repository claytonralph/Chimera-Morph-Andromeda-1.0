// SPDX-License-Identifier: Apache-2.0

package trafficguard

import (
	"sync"
	"time"
)

// SendErrorLogLimiter bounds error log volume per peer without changing the
// failures reported to adaptive feedback or the transport safety governor.
// Counts refer to failed send batches, not packets or delivery acknowledgements.
const SendErrorLogInterval = 10 * time.Second

// SendErrorLogLimiter is a zero-value usable, per-peer limiter for repeat UDP
// send failure diagnostics. It owns policy state; the adapter owns logging
// and all network effects. Do not copy after first use.
//
// Moved from deviceadapter/device/send_error_limiter.go during S1I.
type SendErrorLogLimiter struct {
	mu         sync.Mutex
	lastLog    time.Time
	suppressed uint64
	lastError  string
}

// Failure returns an emission decision and the number of failures suppressed
// since the previous emitted error. The first error is always emitted.
func (l *SendErrorLogLimiter) Failure(now time.Time, msg string) (emit bool, suppressed uint64, previous string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastLog.IsZero() || now.Before(l.lastLog) || now.Sub(l.lastLog) >= SendErrorLogInterval {
		suppressed, previous = l.suppressed, l.lastError
		l.suppressed = 0
		l.lastError = msg
		l.lastLog = now
		return true, suppressed, previous
	}
	if l.suppressed < ^uint64(0) {
		l.suppressed++
	}
	l.lastError = msg
	return false, 0, ""
}

// Recovery flushes any suppressed errors as one summary, and resets the burst
// so a future outage will immediately report its first failure.
func (l *SendErrorLogLimiter) Recovery() (suppressed uint64, lastError string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	suppressed, lastError = l.suppressed, l.lastError
	l.suppressed = 0
	l.lastError = ""
	l.lastLog = time.Time{}
	return suppressed, lastError
}
