// SPDX-License-Identifier: Apache-2.0

// Package resourceprobe provides optional OS-native process resource gauges.
package resourceprobe

import "errors"

var ErrUnsupported = errors.New("process handle probe not supported on this platform")
var ErrIncomplete = errors.New("process handle probe incomplete")
