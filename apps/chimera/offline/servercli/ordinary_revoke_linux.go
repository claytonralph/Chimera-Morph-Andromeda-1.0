// SPDX-License-Identifier: Apache-2.0

//go:build linux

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

type revokedPeerFlags []string

func (p *revokedPeerFlags) String() string { return fmt.Sprintf("%d selected identities", len(*p)) }
func (p *revokedPeerFlags) Set(value string) error {
	if len(*p) >= 63 || len(value) != 44 {
		return errors.New("invalid public identity")
	}
	*p = append(*p, value)
	return nil
}

func Revoke(args []string, output io.Writer) error {
	f := flag.NewFlagSet("ordinary-revoke", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	source := f.String("config", "", "existing private ordinary server configuration")
	target := f.String("output", "", "new private replacement configuration")
	var peers revokedPeerFlags
	f.Var(&peers, "peer", "public identity to remove; repeat")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || profileinput.MissingLocalOwner(output) || len(peers) == 0 ||
		!filepath.IsAbs(*source) || filepath.Clean(*source) != *source ||
		!filepath.IsAbs(*target) || filepath.Clean(*target) != *target || *source == *target {
		return errors.New("revocation requires distinct absolute local configuration paths and explicit peer identities")
	}
	profile, cfg, err := LoadValidatedProfile(*source)
	if err != nil || ValidateGatewayProfile(cfg) != nil {
		return errors.New("ordinary source profile unavailable")
	}
	revised, count, err := directsetup.RevokeEnrolledPeers(profile, peers)
	if err != nil {
		return err
	}
	if err := PublishProfile(*target, revised); err != nil {
		return err
	}
	receipt := fmt.Sprintf("Replacement profile created. Removed peers: %d; retained peers: %d. Original and running service unchanged; revocation is not active.\n", count, len(cfg.Peers)-count)
	n, err := io.WriteString(output, receipt)
	if err != nil || n != len(receipt) {
		return errors.New("replacement published; receipt incomplete")
	}
	return nil
}
