// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package wfpguard

import "errors"

// Guard is the Windows WFP kill switch; it does not exist elsewhere.
type Guard struct{}

// Available is false: WFP is Windows-only.
func Available() bool { return false }

// Enable always fails off Windows.
func Enable(c Config) (*Guard, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return nil, errors.New("the WFP kill switch is Windows-only")
}

func (*Guard) Verify() error    { return errors.New("the WFP kill switch is Windows-only") }
func (*Guard) FilterCount() int { return 0 }
func (*Guard) Close() error     { return nil }
