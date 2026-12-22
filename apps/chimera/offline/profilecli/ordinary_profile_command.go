// SPDX-License-Identifier: Apache-2.0

//go:build linux || windows

package profilecli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"

	"chimera.dev/chimeraapp/offline/directsetup"
	"chimera.dev/chimeraapp/offline/profileinput"
)

// Offline local assembly only. Private keys are read from an explicitly
// supplied private file, not flags or stdout. The existing foreground
// admission and publication reader validate the completed profile.
func Profile(args []string, output io.Writer) error {
	f := flag.NewFlagSet("ordinary-profile", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "new private client configuration")
	keyPath := f.String("private-key-file", "", "existing private key file")
	serverKey := f.String("server-public-key", "", "enrolled server public identity")
	serverAddress := f.String("server-address", directsetup.ServerAddress, "private server address/prefix")
	clientAddress := f.String("client-address", "", "assigned client address")
	endpointText := f.String("endpoint", "", "explicit server IP:port")
	mtu := f.Int("mtu", directsetup.MTU, "tunnel MTU")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || !filepath.IsAbs(*path) || !filepath.IsAbs(*keyPath) || filepath.Clean(*path) != *path || filepath.Clean(*keyPath) != *keyPath || *path == *keyPath || profileinput.MissingLocalOwner(output) {
		return errors.New("invalid ordinary client profile request")
	}
	server, err := netip.ParsePrefix(*serverAddress)
	if err != nil {
		return errors.New("invalid server address")
	}
	client, err := netip.ParseAddr(*clientAddress)
	if err != nil {
		return errors.New("invalid client address")
	}
	endpoint, err := netip.ParseAddrPort(*endpointText)
	if err != nil {
		return errors.New("invalid endpoint")
	}
	if err := ValidateEnrolledPath(*path); err != nil {
		return err
	}
	private, err := directsetup.ReadLocalIdentity(*keyPath)
	if err != nil {
		return err
	}
	profile, err := directsetup.EnrolledClientProfile(private, *serverKey, server, client, endpoint, *mtu)
	if err != nil {
		return err
	}
	return publishOrdinaryClientProfile(*path, profile, private, output)
}

func publishOrdinaryClientProfile(path, profile, private string, output io.Writer) error {
	if err := ValidateEnrolledProfile(profile); err != nil {
		return err
	}
	read := func(path string) (string, error) {
		text, err := ReadEnrolledProfile(path)
		if err != nil {
			return "", err
		}
		if err := ValidateEnrolledProfile(text); err != nil {
			return "", err
		}
		return text, nil
	}
	if err := directsetup.PublishPrivateProfile(path, profile, read, nil); err != nil {
		return err
	}
	public, err := directsetup.PublicKeyForPrivate(private)
	if err != nil {
		return errors.New("profile published; public receipt unavailable")
	}
	receipt := fmt.Sprintf("Client public key: %s\nConfiguration created; connection not started.\n", public)
	n, err := io.WriteString(output, receipt)
	if err != nil || n != len(receipt) {
		return errors.New("profile published; public receipt incomplete")
	}
	return nil
}
