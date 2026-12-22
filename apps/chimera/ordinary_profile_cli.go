// SPDX-License-Identifier: Apache-2.0

//go:build linux || windows

// Original Chimera contribution.
package main

import (
	"chimera.dev/chimeraapp/offline/profilecli"
	"io"
)

func runOrdinaryIdentityCommand(args []string, out io.Writer) error {
	return profilecli.Identity(args, out)
}
func runOrdinaryProfileCommand(args []string, out io.Writer) error {
	return profilecli.Profile(args, out)
}
func runOrdinaryAuditCommand(args []string, out io.Writer) error { return profilecli.Audit(args, out) }
