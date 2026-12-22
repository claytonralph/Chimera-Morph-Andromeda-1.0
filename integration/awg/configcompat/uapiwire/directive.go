// SPDX-License-Identifier: MIT

// Portions derived from wireguard-go / amneziawg-go UAPI code (Copyright (C) 2017-2026 WireGuard LLC), MIT licence.
// Extracted and adapted from the V11.215 device UAPI framing and SET parsing.
// Existing upstream-derived source licences and copyright remain applicable.
// Authorship and relicensing eligibility have not been independently verified.

package uapiwire

// Directive is a parsed, ordered SET line. LineIndex always refers to the
// original bounded request, so device-level DNS preflights remain stable.
type Directive struct {
	LineIndex   int
	Key         string
	Value       string
	PeerSection bool
}

// SetPlan parses an entire framed request before any live device changes.
// It does not authorize individual fields or promise atomic device mutation.
type SetPlan struct {
	Directives []Directive
}
