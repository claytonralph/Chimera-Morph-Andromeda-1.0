// SPDX-License-Identifier: Apache-2.0

package winstartup

import (
	"context"
	"errors"
	"time"
)

// Monitor periodically checks a persistent external firewall policy. The
// policy must remain active independently of this process. A monitor is NOT
// a packet filter and cannot prevent egress if another privileged actor
// disables the firewall between checks.
func Monitor(ctx context.Context, interval time.Duration, verify func() error) <-chan error {
	failures := make(chan error, 1)
	if interval <= 0 || verify == nil {
		failures <- errors.New("invalid firewall monitor configuration")
		return failures
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := verify(); err != nil {
					select {
					case failures <- err:
					default:
					}
					return
				}
			}
		}
	}()
	return failures
}
