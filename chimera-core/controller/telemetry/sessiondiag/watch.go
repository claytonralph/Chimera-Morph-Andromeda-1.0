// SPDX-License-Identifier: Apache-2.0

package sessiondiag

import (
	"context"
	"time"
)

// Watch runs one synchronous, advisory observation at a time. Cancellation
// joins the already-admitted observation without interrupting event consumption.
// It does not spawn unbounded workers or grant authority over the tunnel.
// A synchronous backend may exceed its deadline.
// A failed observation is not a request to restart or reconnect the backend.
func Watch(ctx context.Context, interval, timeout time.Duration, observe func(context.Context)) error {
	if interval <= 0 || timeout <= 0 || observe == nil {
		return ErrEvidence
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		sample, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		observe(sample)
		cancel()
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// StartWatch gives an application owner a single cancellation-and-join handle
// for the existing advisory observer. Stop is safe to call repeatedly or
// concurrently. It does not impose a new deadline on an admitted observation.
func StartWatch(ctx context.Context, interval, timeout time.Duration, observe func(context.Context)) (stop func() error, err error) {
	if ctx == nil || interval <= 0 || timeout <= 0 || observe == nil {
		return nil, ErrEvidence
	}
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var result error
	go func() {
		defer close(done)
		result = Watch(workerCtx, interval, timeout, observe)
	}()
	return func() error {
		cancel()
		<-done
		return result
	}, nil
}
