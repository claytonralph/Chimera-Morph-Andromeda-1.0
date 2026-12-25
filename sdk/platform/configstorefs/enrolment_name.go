// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package configstorefs

import "strings"

// Keep enrolment outside the mutable config/vault slot namespace. Restrict
// Windows aliases, device names, ADS, separators and trailing dots/spaces.
func validEnrolmentName(name string) bool {
	stem, ext, ok := strings.Cut(name, ".")
	if !ok || (ext != "key" && ext != "conf") || len(stem) < 1 || len(stem) > 63 {
		return false
	}
	for i, c := range stem {
		alpha := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alpha && (i == 0 || c != '_' && c != '-') {
			return false
		}
	}
	upper := strings.ToUpper(stem)
	switch upper {
	case "CON", "PRN", "AUX", "NUL":
		return false
	}
	if len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) && upper[3] >= '0' && upper[3] <= '9' {
		return false
	}
	return true
}
