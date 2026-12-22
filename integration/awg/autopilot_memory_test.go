// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAutopilotMemoryRoundTrip(t *testing.T) {
	m := &autopilotMemory{path: filepath.Join(t.TempDir(), "Chimera", "autopilot-memory.json")}
	m.Remember("net-a", []byte(`{"rungs":{}}`))
	got, ok := m.Recall("net-a")
	if !ok || string(got) != `{"rungs":{}}` {
		t.Fatalf("recall after remember: %q %v", got, ok)
	}
	if _, ok := m.Recall("net-b"); ok {
		t.Fatal("unknown network recalled")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(m.path, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, ok := m.Recall("net-a"); ok {
			t.Fatal("a memory file others can read was trusted")
		}
	}
}

// Go reports every Windows file as 0666, so a mode check there would reject
// the memory forever and the app would never start on the transport it
// learned for a network.
func TestAutopilotMemoryPrivacyIsPlatformAware(t *testing.T) {
	for _, c := range []struct {
		mode fs.FileMode
		goos string
		want bool
	}{
		{0o600, "linux", true},
		{0o644, "linux", false},
		{0o660, "darwin", false},
		{0o666, "windows", true},
		{0o444, "windows", true},
	} {
		if got := autopilotMemoryPrivate(c.mode, c.goos); got != c.want {
			t.Errorf("%v on %s: got %v, want %v", c.mode, c.goos, got, c.want)
		}
	}
}
