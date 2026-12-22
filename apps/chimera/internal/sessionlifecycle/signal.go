// SPDX-License-Identifier: Apache-2.0

// Package sessionlifecycle contains shared application admission checks. It
// owns no network resources, backend implementations, or security policy.
package sessionlifecycle

import (
	"context"
	"errors"
)

var ErrMissingSignal = errors.New("session termination signal unavailable")
var ErrSessionEnded = errors.New("session ended during startup")

// CheckLive rejects missing and already closed signals before the application
// publishes admission. Callers must also monitor the same signal afterwards.
func CheckLive(done <-chan struct{}) error {
	if done == nil {
		return ErrMissingSignal
	}
	select {
	case <-done:
		return ErrSessionEnded
	default:
		return nil
	}
}

var ErrBackendEnded = errors.New("VPN backend stopped unexpectedly")
var ErrRuntimeEnded = errors.New("session runtime stopped unexpectedly")

// WaitForEnd observes the existing lifetime signals. If cancellation and
// unexpected termination are both observable, retain the termination
// evidence. A nil runtime signal denotes an absent optional runtime.
// It does not start, stop or restart any resource.
func WaitForEnd(ctx context.Context, backend, runtime <-chan struct{}) error {
	if ctx == nil || backend == nil {
		return ErrMissingSignal
	}
	select {
	case <-ctx.Done():
	case <-backend:
	case <-runtime:
	}
	var cause error
	select {
	case <-backend:
		cause = ErrBackendEnded
	default:
	}
	select {
	case <-runtime:
		cause = errors.Join(cause, ErrRuntimeEnded)
	default:
	}
	if cause != nil {
		return cause
	}
	// An explicit cancellation is normal; an elapsed deadline is not.
	if err := ctx.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
