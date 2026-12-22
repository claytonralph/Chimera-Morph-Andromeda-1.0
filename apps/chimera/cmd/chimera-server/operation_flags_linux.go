// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package main

import (
	"errors"
	"flag"
)

// Validate the explicitly selected command before any file publication,
// key generation, prompting or native startup. Read-only and provisioning
// operations must not silently consume runtime flags or each other.
// The dedicated gateway operation checks retain their existing restrictions.
func validateServerOperationFlags(f *flag.FlagSet) error {
	selected := make(map[string]bool)
	f.Visit(func(v *flag.Flag) { selected[v.Name] = true })
	var mode string
	for _, name := range []string{"check", "generate-keys", "generate-profile", "init-config", "init-direct-config", "init-direct-morph-genome-config", "endurance-setup"} {
		if !selected[name] {
			continue
		}
		if mode != "" || f.Lookup(name).Value.String() != "true" {
			return errors.New("select exactly one server operation; explicit false operation selectors are not supported")
		}
		mode = name
	}
	if mode == "" {
		return nil
	}
	allowed := map[string]bool{mode: true}
	switch mode {
	case "check":
		allowed["config"] = true
		// Preserve the existing check invocation with an explicit interface.
		allowed["interface"] = true
	case "init-config", "init-direct-config", "init-direct-morph-genome-config":
		allowed["config"] = true
		if mode == "init-direct-config" {
			allowed["client-public-key"] = true
		}
	case "endurance-setup":
		// This historical command creates a dedicated profile and starts
		// the session; it is not a read-only operation. Its generated profile
		// does not enable continuous PQ.
		for _, name := range []string{"config", "interface", "gateway", "endurance-probe", "diagnostic-bundle"} {
			allowed[name] = true
		}
	}
	for name := range selected {
		if !allowed[name] {
			return errors.New("server operation has incompatible options; select a standalone operation")
		}
	}
	return nil
}
