// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"errors"
	"golang.org/x/sys/windows"
	"testing"
)

func TestNativeWindowsInterfaceVerifier(t *testing.T) {
	for _, change := range []string{"alias", "index", "luid", "guid", "query"} {
		t.Run(change, func(t *testing.T) {
			var original windows.MibIfRow2
			original.InterfaceLuid = 19
			original.InterfaceIndex = 7
			original.InterfaceGuid.Data1 = 42
			copy(original.Alias[:], windows.StringToUTF16("Chimera"))
			row := original
			var readErr error
			verify, err := newWindowsInterfaceVerifier(19, "chimera", func(uint64) (windows.MibIfRow2, error) { return row, readErr })
			if err != nil {
				t.Fatal(err)
			}
			if err := verify(); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "alias":
				clear(row.Alias[:])
				copy(row.Alias[:], windows.StringToUTF16("Replacement"))
			case "index":
				row.InterfaceIndex++
			case "luid":
				row.InterfaceLuid++
			case "guid":
				row.InterfaceGuid.Data1++
			case "query":
				readErr = errors.New("unavailable")
			}
			if verify() == nil {
				t.Fatal("changed identity accepted")
			}
			row = original
			readErr = nil
			if verify() == nil {
				t.Fatal("retired identity accepted")
			}
		})
	}
}
