//go:build !linux && !windows

// SPDX-License-Identifier: Apache-2.0
package resourceprobe

// OpenHandles deliberately reports unsupported rather than returning a fake zero.
func OpenHandles() (uint64, error) { return 0, ErrUnsupported }
