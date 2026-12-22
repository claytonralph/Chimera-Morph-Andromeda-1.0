// SPDX-License-Identifier: Apache-2.0

package coreruntime

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestInventoryCarriersReportStandby(t *testing.T) {
	inv := Inventory(Composition{HostServices: HostServices{Autopilot: true, QUICReady: true, TLSReady: true, TLS: true}})
	want := map[string]ModuleState{"QUIC / HTTP3": StateStandby, "TCP / TLS": StateActive, "Post-quantum": StateDisabled, "Kill switch (Linux)": StateDisabled}
	for _, m := range inv {
		if w, ok := want[m.Name]; ok && m.State != w {
			t.Errorf("%s = %s, want %s", m.Name, m.State, w)
		}
	}
}

// TestIndependentTreesNeverImportBackends enforces the Apache 2.0 boundary:
// no Chimera Core, transport or platform source (all build tags,
// tests included) and no go.mod may reference WireGuard or AmneziaWG.
func TestIndependentTreesNeverImportBackends(t *testing.T) {
	root := filepath.Join("..", "..")
	forbidden := []string{"wireguard", "amnezia", "zx2c4", "wgadapter", "awgadapter", "gvisor.dev", "wintun"}
	trees := []string{"chimera-core", "transport", "platform"}
	checked := 0
	for _, tree := range trees {
		dir := filepath.Join(root, tree)
		if _, err := os.Stat(dir); err != nil {
			t.Skipf("source tree %s not present", tree)
		}
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			switch {
			case strings.HasSuffix(p, ".go"):
				f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
				if err != nil {
					return err
				}
				checked++
				for _, im := range f.Imports {
					path, _ := strconv.Unquote(im.Path.Value)
					for _, bad := range forbidden {
						if strings.Contains(strings.ToLower(path), bad) {
							t.Errorf("%s imports backend package %s", p, path)
						}
					}
				}
			case d.Name() == "go.mod":
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				for _, line := range strings.Split(string(b), "\n") {
					l := strings.ToLower(strings.TrimSpace(line))
					if strings.HasPrefix(l, "//") || strings.HasPrefix(l, "module ") {
						continue
					}
					for _, bad := range forbidden {
						if strings.Contains(l, bad) {
							t.Errorf("%s requires backend module: %s", p, line)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// A floor proving the walk saw the trees (about 490 files at 1.0).
	if checked < 400 {
		t.Fatalf("only %d files checked", checked)
	}
}
