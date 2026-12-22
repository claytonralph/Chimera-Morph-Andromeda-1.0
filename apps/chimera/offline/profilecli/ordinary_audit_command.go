// SPDX-License-Identifier: Apache-2.0

//go:build linux || windows

package profilecli

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"path/filepath"

	"chimera.dev/chimeraapp/offline/directsetup"
	"chimera.dev/chimeraapp/offline/profileinput"
)

type auditPaths []string

func (p *auditPaths) String() string { return "local private profiles" }
func (p *auditPaths) Set(value string) error {
	if len(*p) >= 64 || !filepath.IsAbs(value) || filepath.Clean(value) != value {
		return errors.New("absolute clean local profile path required")
	}
	for _, old := range *p {
		if old == value {
			return errors.New("duplicate profile path")
		}
	}
	*p = append(*p, value)
	return nil
}

func readLocalAuditProfile(path string) (string, error) {
	text, err := ReadEnrolledProfile(path)
	if err != nil {
		return "", errors.New("private audit profile unavailable")
	}
	return text, nil
}

// Local files only; no output except typed findings and counts.
func Audit(args []string, output io.Writer) error {
	f := flag.NewFlagSet("ordinary-audit", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	server := f.String("server", "", "local private server profile")
	var paths auditPaths
	f.Var(&paths, "client", "local private client profile; repeat")
	if err := f.Parse(args); err != nil || f.NArg() != 0 || profileinput.MissingLocalOwner(output) ||
		!filepath.IsAbs(*server) || filepath.Clean(*server) != *server || len(paths) == 0 {
		return errors.New("invalid local profile audit request")
	}
	for _, path := range paths {
		if path == *server {
			return errors.New("server and client paths must differ")
		}
	}
	sc, err := readLocalAuditProfile(*server)
	if err != nil {
		return err
	}
	clients := make([]string, 0, len(paths))
	for _, path := range paths {
		cc, err := readLocalAuditProfile(path)
		if err != nil {
			return err
		}
		clients = append(clients, cc)
	}
	report := directsetup.AuditEnrolledProfiles(sc, clients)
	if err := json.NewEncoder(output).Encode(report); err != nil {
		return errors.New("audit report output incomplete")
	}
	if !report.Complete {
		return errors.New("offline profile consistency audit failed")
	}
	return nil
}
