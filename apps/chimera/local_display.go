// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxLocalDisplayMessage = 4096

// This is an additional local UI boundary, not a replacement for typed
// backend errors or the canonical diagnostic export policy. Preserve
// ordinary error details and event records. Suppress a whole message when
// known private key material may be present, including wrapped values.
var privateDisplayField = regexp.MustCompile(`(?i)(?:^|[^[:alnum:]_])(?:private[ _-]*key|preshared[ _-]*key|header[ _-]*protection[ _-]*key|authorization|access[ _-]*token|bearer[ _-]*token)[[:space:]"']*[:=]`)
var privatePEMBegin = regexp.MustCompile(`(?i)-----BEGIN[[:space:]]+[^\r\n-]*PRIVATE[[:space:]]+KEY-----`)

func localDisplayMessage(message string) string {
	if len(message) > maxLocalDisplayMessage {
		// Do not truncate before checking sensitive data. Reject oversized
		// messages outright, avoiding a partial credential in the UI.
		return "[oversized local message omitted]"
	}
	if !utf8.ValidString(message) {
		return "[invalid local message omitted]"
	}
	// Apply the credential boundary to the original and the normalised
	// display form. Formatting characters must not conceal a private field.
	if privateDisplayField.MatchString(message) || privatePEMBegin.MatchString(message) {
		return "[local message withheld: possible private credential]"
	}
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, message)
	if privateDisplayField.MatchString(clean) || privatePEMBegin.MatchString(clean) {
		return "[local message withheld: possible private credential]"
	}
	return clean
}

func localLogLevel(level string) string {
	switch level {
	case "DEBUG", "INFO", "WARN", "ERROR", "TRACE", "FATAL":
		return level
	default:
		return "UNKNOWN"
	}
}
