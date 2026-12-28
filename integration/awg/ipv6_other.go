// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin

package awgadapter

func hostHasIPv6(string) bool { return false }
