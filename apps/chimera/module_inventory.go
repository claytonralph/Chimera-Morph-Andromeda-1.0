// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"runtime/debug"
)

type moduleInventoryEntry struct {
	Module        string `json:"module"`
	BuildPresence string `json:"build_presence"`
	RuntimeState  string `json:"runtime_state"`
}

type moduleInventory struct {
	Scope   string                 `json:"scope"`
	Modules []moduleInventoryEntry `json:"modules"`
}

// Only report the presence of known module identities in Go build metadata.
// This does not inspect session state, initialise engines or grant capabilities.
func describeModuleInventory(info *debug.BuildInfo, available bool) moduleInventory {
	result := moduleInventory{Scope: "build_metadata_only"}
	for _, name := range []string{
		"chimera.dev/morphengine",
		"chimera.dev/genomeengine",
		"chimera.dev/configengine",
		"chimera.dev/controller",
		"chimera.dev/coreruntime",
		"chimera.dev/releaseverify",
		"chimera.dev/contracts",
		"chimera.dev/dataplaneengine",
		"chimera.dev/devicepolicy",
		"chimera.dev/enduranceanalysis",
		"chimera.dev/mobilityengine",
		"chimera.dev/peerstate",
		"chimera.dev/pq",
		"chimera.dev/resourcemonitor",
		"chimera.dev/transportcontrol",
		"chimera.dev/winstartup",
		"chimera.dev/awgadapter",
		"chimera.dev/awgadapter/configcompat",
		"chimera.dev/chimeraapp/offline",
		"chimera.dev/platform/configstorefs",
		"chimera.dev/resourceprobe",
		"chimera.dev/door",
		"chimera.dev/netguard",
		"chimera.dev/platform",
		"chimera.dev/quicbridge",
		"chimera.dev/tlsbridge",
		"chimera.dev/winsecret",
	} {
		entry := moduleInventoryEntry{Module: name, BuildPresence: "metadata_unavailable", RuntimeState: "not_assessed"}
		if available && info != nil {
			entry.BuildPresence = "not_reported"
			count := 0
			for _, dep := range info.Deps {
				if dep != nil && dep.Path == name {
					count++
				}
			}
			if count == 1 {
				entry.BuildPresence = "reported"
			} else if count > 1 {
				entry.BuildPresence = "ambiguous"
			}
		}
		result.Modules = append(result.Modules, entry)
	}
	return result
}

func runModuleInventory(args []string, output io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: chimera inspect-build")
	}
	info, available := debug.ReadBuildInfo()
	raw, err := json.Marshal(describeModuleInventory(info, available))
	if err == nil && !missingLocalOwner(output) {
		raw = append(raw, '\n')
		n, writeErr := output.Write(raw)
		if writeErr == nil && n == len(raw) {
			return nil
		}
	}
	return errors.New("build inventory unavailable")
}
