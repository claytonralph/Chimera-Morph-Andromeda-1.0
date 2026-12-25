// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"context"
	"errors"
	"time"
)

var errAddressNotReady = errors.New("native tunnel address readiness unconfirmed")

// Pending address configuration (e.g. IPv6 duplicate-address detection) is
// normal during startup. Poll only read-only observations, never disable DAD
// or retry mutations. A terminal mismatch is not a pending observation.
func waitAddressReadiness(ctx context.Context, interval time.Duration, observe func() (bool, error)) error {
	if ctx == nil || observe == nil || interval <= 0 {
		return errAddressNotReady
	}
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(errAddressNotReady, err)
		}
		ready, err := observe()
		if err != nil {
			return errors.Join(errAddressNotReady, err)
		}
		if err := ctx.Err(); err != nil {
			return errors.Join(errAddressNotReady, err)
		}
		if ready {
			return nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(errAddressNotReady, ctx.Err())
		case <-timer.C:
		}
	}
}

const nativeAddressReadinessTimeout = 8 * time.Second
const nativeAddressReadinessInterval = 200 * time.Millisecond
