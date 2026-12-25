//go:build !linux

// SPDX-License-Identifier: Apache-2.0
package tlsbridge

import "os"

func openCredential(path string) (*os.File, error) { return os.Open(path) }
