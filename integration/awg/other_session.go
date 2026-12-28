// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package awgadapter

// OtherSession is for macOS, where a tunnel's name does not tell whose it is.
func OtherSession() error { return nil }
