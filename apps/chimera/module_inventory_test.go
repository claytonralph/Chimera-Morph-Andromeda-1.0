// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestModuleInventorySeparatesBuildPresenceFromRuntime(t *testing.T) {
	info := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "chimera.dev/morphengine", Replace: &debug.Module{Path: "/private/local/source"}},
		{Path: "chimera.dev/genomeengine"},
		{Path: "chimera.dev/genomeengine"},
		nil,
	}}
	result := describeModuleInventory(info, true)
	if result.Scope != "build_metadata_only" || len(result.Modules) != 27 {
		t.Fatal("unexpected inventory scope")
	}
	if result.Modules[0].BuildPresence != "reported" || result.Modules[1].BuildPresence != "ambiguous" || result.Modules[2].BuildPresence != "not_reported" {
		t.Fatal("incorrect dependency projection")
	}
	for _, entry := range result.Modules {
		if entry.RuntimeState != "not_assessed" {
			t.Fatal("build inventory asserted runtime state")
		}
	}
	raw, err := json.Marshal(result)
	if err != nil || strings.Contains(string(raw), "/private/local/source") {
		t.Fatal("local build path exposed")
	}
	for _, entry := range describeModuleInventory(nil, false).Modules {
		if entry.BuildPresence != "metadata_unavailable" {
			t.Fatal("missing metadata treated as absence")
		}
	}
}

func TestModuleInventoryCommand(t *testing.T) {
	var out bytes.Buffer
	if err := runModuleInventory([]string{"extra"}, &out); err == nil || out.Len() != 0 {
		t.Fatal("unexpected argument accepted")
	}
	if err := runModuleInventory(nil, &out); err != nil {
		t.Fatal(err)
	}
	var result moduleInventory
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Scope != "build_metadata_only" || len(result.Modules) != 27 {
		t.Fatal("unexpected inventory output", err)
	}
}

func TestModuleInventoryCoversWorkspaceDependencies(t *testing.T) {
	want := []string{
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
	}
	deps := make([]*debug.Module, 0, len(want))
	for _, name := range want {
		deps = append(deps, &debug.Module{Path: name})
	}
	got := describeModuleInventory(&debug.BuildInfo{Deps: deps}, true)
	if len(got.Modules) != len(want) {
		t.Fatal("workspace inventory incomplete")
	}
	seen := make(map[string]bool)
	for _, entry := range got.Modules {
		if seen[entry.Module] || entry.BuildPresence != "reported" || entry.RuntimeState != "not_assessed" {
			t.Fatalf("invalid inventory entry: %+v", entry)
		}
		seen[entry.Module] = true
	}
	for _, name := range want {
		if !seen[name] {
			t.Errorf("missing module %s", name)
		}
	}
}

// Check the actual cumulative tree as well as synthetic build metadata.
// SDK-only or standalone application checkouts do not contain go.work.
func TestModuleInventoryCoversCumulativeSource(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.work")); os.IsNotExist(err) {
		t.Skip("cumulative workspace not present")
	} else if err != nil {
		t.Fatal(err)
	}
	expected := make(map[string]bool)
	for _, tree := range []string{"apps", "chimera-core", "integration", "platform", "transport"} {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || d.Name() != "go.mod" {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 2 && fields[0] == "module" && strings.HasPrefix(fields[1], "chimera.dev/") && fields[1] != "chimera.dev/chimeraapp" {
					expected[fields[1]] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	got := describeModuleInventory(nil, false)
	if len(got.Modules) != len(expected) {
		t.Errorf("inventory has %d entries, cumulative source has %d dependencies", len(got.Modules), len(expected))
	}
	for _, entry := range got.Modules {
		if !expected[entry.Module] {
			t.Errorf("unmatched inventory module: %s", entry.Module)
		}
		delete(expected, entry.Module)
	}
	for module := range expected {
		t.Errorf("missing cumulative source module: %s", module)
	}
}

func TestModuleInventoryRejectsFailedDelivery(t *testing.T) {
	for _, write := range []releaseReportWriter{
		func(p []byte) (int, error) { return len(p) - 1, nil },
		func(p []byte) (int, error) { return 0, nil },
		func(p []byte) (int, error) { return len(p) + 1, nil },
		func(p []byte) (int, error) { return len(p), os.ErrPermission },
	} {
		calls := 0
		err := runModuleInventory(nil, releaseReportWriter(func(p []byte) (int, error) { calls++; return write(p) }))
		if err == nil || err.Error() != "build inventory unavailable" || calls != 1 {
			t.Fatalf("invalid delivery result: %v, %d", err, calls)
		}
	}
	var missing *bytes.Buffer
	for _, err := range []error{runModuleInventory(nil, nil), runModuleInventory(nil, missing)} {
		if err == nil {
			t.Fatal("missing destination accepted")
		}
	}
}
