// SPDX-License-Identifier: Apache-2.0

//go:build linux

package servercli

import (
	coreprofile "chimera.dev/configengine/profile"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"

	"chimera.dev/chimeraapp/offline/directsetup"
	"chimera.dev/chimeraapp/offline/profileinput"
)

type ordinaryPeerFlags []directsetup.EnrolledPeer

func (p *ordinaryPeerFlags) String() string { return fmt.Sprintf("%d explicit peers", len(*p)) }
func (p *ordinaryPeerFlags) Set(value string) error {
	key, address, ok := strings.Cut(value, "@")
	ip, err := netip.ParseAddr(address)
	if !ok || err != nil || len(*p) >= 64 {
		return errors.New("peer requires public key and IPv4 address")
	}
	*p = append(*p, directsetup.EnrolledPeer{PublicKey: key, Address: ip})
	return nil
}

func Enrol(args []string, output io.Writer) error {
	f := flag.NewFlagSet("ordinary-enrol", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "new private server configuration")
	address := f.String("address", directsetup.ServerAddress, "private tunnel address and prefix")
	port := f.Int("port", directsetup.Port, "UDP listen port")
	mtu := f.Int("mtu", directsetup.MTU, "tunnel MTU")
	var peers ordinaryPeerFlags
	f.Var(&peers, "peer", "explicit public key@assigned IPv4 address; repeat per client")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || !filepath.IsAbs(*path) || len(peers) == 0 || profileinput.MissingLocalOwner(output) {
		return errors.New("invalid ordinary enrolment request")
	}
	server, err := netip.ParsePrefix(*address)
	if err != nil {
		return errors.New("invalid server address")
	}
	pair, err := coreprofile.GenerateKeyPair()
	if err != nil {
		return errors.New("server key generation failed")
	}
	profile, err := directsetup.EnrolledServerProfile(pair.PrivateKey, server, *port, *mtu, peers)
	if err != nil {
		return err
	}
	if err := PublishProfile(*path, profile); err != nil {
		return err
	}
	receipt := fmt.Sprintf("Server public key: %s\nEnrolled peers: %d\nConfiguration created; service not started.\n", pair.PublicKey, len(peers))
	n, err := io.WriteString(output, receipt)
	if err != nil || n != len(receipt) {
		return errors.New("profile published; public receipt incomplete")
	}
	return nil
}
