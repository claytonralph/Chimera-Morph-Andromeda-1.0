// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package main

import (
	"chimera.dev/chimeraapp/offline/servercli"
	coreprofile "chimera.dev/configengine/profile"
	"io"
)

func runOrdinaryEnrolment(args []string, out io.Writer) error  { return servercli.Enrol(args, out) }
func runOrdinaryAdd(args []string, out io.Writer) error        { return servercli.Add(args, out) }
func runOrdinaryRevocation(args []string, out io.Writer) error { return servercli.Revoke(args, out) }
func loadValidatedServerProfile(path string) (string, coreprofile.Config, error) {
	return servercli.LoadValidatedProfile(path)
}

func publishEnrolledServerProfile(path, profile string) error {
	return servercli.PublishProfile(path, profile)
}
