//go:build linux

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"chimera.dev/chimeraapp/internal/diagnosticexport"
	"io"
)

func writeDiagnosticBundle(path string, collector interface{ WriteBundle(io.Writer) error }) error {
	return diagnosticexport.Write(path, collector)
}
