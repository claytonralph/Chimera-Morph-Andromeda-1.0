// SPDX-License-Identifier: Apache-2.0

package winstartup

import "strings"

// A verifier acknowledgement is a complete, unique line, never a substring
// embedded in a diagnostic or a repeated acknowledgement.
func exactVerificationMarker(output, marker string) bool {
	if len(output) > 65536 || marker == "" {
		return false
	}
	count := 0
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == marker {
			count++
		}
	}
	return count == 1
}
