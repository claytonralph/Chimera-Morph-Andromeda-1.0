// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package configstorefs

import (
	"strings"
	"testing"
)

func TestEnrolmentRecordNames(t *testing.T) {
	for _, name := range []string{"identity.key", "client-1.conf", "Node_A.key", strings.Repeat("a", 63) + ".conf"} {
		if !validEnrolmentName(name) {
			t.Fatalf("valid record name rejected: %q", name)
		}
	}
	for _, name := range []string{"", "active.cfg", "previous.cfg", "../node.key", `a\b.key`, "node.key:stream", "node.key ", "node.key.", "node.other.key", "-node.key", "CON.key", "prn.conf", "aux.key", "nul.key", "COM1.conf", "lpt9.key", "COM0.key", "COM¹.key", "é.key", strings.Repeat("a", 64) + ".key"} {
		if validEnrolmentName(name) {
			t.Fatalf("unsafe record name accepted: %q", name)
		}
	}
}
