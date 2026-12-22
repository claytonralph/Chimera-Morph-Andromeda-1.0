// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package releaseverify

import (
	"testing"
)

func TestBatch46WindowsReservedArtifactNames(t *testing.T) {
	for _, name := range []string{"CON", "nul.txt", "COM1.zip", "LPT9.exe", "AUX.tar.gz", "PRN"} {
		t.Run(name, func(t *testing.T) {
			m, _, _ := fixture(t)
			m.Artifacts[0].Name = name
			_, err := EncodeManifest(m)
			requireError(t, err, ErrManifest)
		})
	}
	m, _, _ := fixture(t)
	m.Artifacts[0].Name = "con.txt"
	m.Artifacts[0].OS = "linux"
	if _, err := EncodeManifest(m); err != nil {
		t.Fatal(err)
	}
}
