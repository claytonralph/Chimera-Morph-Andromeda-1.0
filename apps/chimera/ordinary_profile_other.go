// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package main

import (
	"errors"
	"io"
)

func runOrdinaryProfileCommand([]string, io.Writer) error {
	return errors.New("ordinary-profile is supported on Linux and Windows only")
}
