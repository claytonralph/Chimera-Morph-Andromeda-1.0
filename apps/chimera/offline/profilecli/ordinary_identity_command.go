// SPDX-License-Identifier: Apache-2.0

//go:build linux || windows

package profilecli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"chimera.dev/chimeraapp/offline/directsetup"
	"chimera.dev/chimeraapp/offline/profileinput"
)

// Local-only key management. No private values enter command arguments,
// output, logs or network messages. Existing keys are never replaced.
func Identity(args []string, output io.Writer) error {
	if len(args) == 0 || profileinput.MissingLocalOwner(output) {
		return errors.New("ordinary-identity requires create or show")
	}
	action := args[0]
	if action != "create" && action != "show" {
		return errors.New("ordinary-identity requires create or show")
	}
	f := flag.NewFlagSet("ordinary-identity", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("key-file", "", "absolute local private identity path")
	if err := f.Parse(args[1:]); err != nil || f.NArg() != 0 || f.NFlag() != 1 ||
		!filepath.IsAbs(*path) || filepath.Clean(*path) != *path {
		return errors.New("ordinary-identity requires an absolute clean key path")
	}
	var public string
	var err error
	if action == "create" {
		public, err = directsetup.CreateLocalIdentity(*path)
	} else {
		public, err = directsetup.LocalPublicIdentity(*path)
	}
	if err != nil {
		return err
	}
	line := fmt.Sprintf("%s\n", public)
	n, err := io.WriteString(output, line)
	if err != nil || n != len(line) {
		if action == "create" {
			return errors.New("identity created; public receipt incomplete")
		}
		return errors.New("public identity output incomplete")
	}
	return nil
}
