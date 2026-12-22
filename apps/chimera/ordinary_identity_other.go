// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package main

import (
	"errors"
	"io"
)

func runOrdinaryIdentityCommand([]string, io.Writer) error {
	return errors.New("ordinary-identity is supported on Linux and Windows only")
}
