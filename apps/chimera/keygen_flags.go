// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"errors"
	"flag"
)

// A key generation request is a standalone offline operation. Never ignore
// flags selecting another owner or requiring a protection, or start a desktop
// when an explicitly false keygen selector was supplied.
func validateStandaloneKeygen(f *flag.FlagSet) error {
	selected := false
	f.Visit(func(v *flag.Flag) {
		if v.Name == "keygen" {
			selected = true
		}
	})
	if !selected {
		return nil
	}
	if f.NFlag() != 1 || f.Lookup("keygen").Value.String() != "true" {
		return errors.New("keygen requires a standalone true key generation request")
	}
	return nil
}
