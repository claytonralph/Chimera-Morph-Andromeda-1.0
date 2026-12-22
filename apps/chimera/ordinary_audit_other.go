// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows

package main

import (
	"errors"
	"io"
)

func runOrdinaryAuditCommand([]string, io.Writer) error {
	return errors.New("ordinary-audit is supported on Linux and Windows only")
}
