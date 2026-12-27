// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package awgadapter

func hostHasIPv6(string) bool { return false }
