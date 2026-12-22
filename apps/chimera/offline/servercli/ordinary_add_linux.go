// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package servercli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"chimera.dev/chimeraapp/offline/directsetup"
	"chimera.dev/chimeraapp/offline/profileinput"
)

func Add(args []string, output io.Writer) error {
	f := flag.NewFlagSet("ordinary-add", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	source := f.String("config", "", "existing private ordinary server configuration")
	target := f.String("output", "", "new private replacement configuration")
	var peers ordinaryPeerFlags
	f.Var(&peers, "peer", "explicit public key@assigned IPv4 address; repeat")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || profileinput.MissingLocalOwner(output) || len(peers) == 0 ||
		!filepath.IsAbs(*source) || filepath.Clean(*source) != *source ||
		!filepath.IsAbs(*target) || filepath.Clean(*target) != *target || *source == *target {
		return errors.New("extension requires distinct absolute local configuration paths and explicit peer identities")
	}
	profile, cfg, err := LoadValidatedProfile(*source)
	if err != nil || ValidateGatewayProfile(cfg) != nil {
		return errors.New("ordinary source profile unavailable")
	}
	revised, count, err := directsetup.ExtendEnrolledPeers(profile, peers)
	if err != nil {
		return err
	}
	if err := PublishProfile(*target, revised); err != nil {
		return err
	}
	receipt := fmt.Sprintf("Replacement profile created. Added peers: %d; retained peers: %d. Server identity, original profile and running service unchanged; enrolment is not active.\n", count, len(cfg.Peers))
	n, err := io.WriteString(output, receipt)
	if err != nil || n != len(receipt) {
		return errors.New("replacement published; receipt incomplete")
	}
	return nil
}
