// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin

package awgadapter

func canKeepBlocked() bool { return false }

func networkPresent() bool { return true }

func warmNativeShell() {}
