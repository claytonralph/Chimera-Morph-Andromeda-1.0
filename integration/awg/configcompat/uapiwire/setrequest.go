// SPDX-License-Identifier: MIT

// Portions derived from wireguard-go / amneziawg-go UAPI code (Copyright (C) 2017-2026 WireGuard LLC), MIT licence.
// Extracted and adapted from the V11.215 device UAPI framing and SET parsing.
// Existing upstream-derived source licences and copyright remain applicable.
// Authorship and relicensing eligibility have not been independently verified.

package uapiwire

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

const (
	maxSetBytes     = 8 << 20
	maxSetLineBytes = 64 << 10
)

// ParseSetPlan refuses malformed framing and key/value separators, while
// preserving ordering and duplicate keys for legacy UAPI semantics.
func ParseSetPlan(lines []string) (SetPlan, error) {
	var plan SetPlan
	if len(lines) == 0 || lines[len(lines)-1] != "" {
		return plan, fmt.Errorf("UAPI SET has no terminating blank line")
	}
	inPeer := false
	for index, line := range lines[:len(lines)-1] {
		if line == "" {
			return SetPlan{}, fmt.Errorf("UAPI SET contains directives after terminator")
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			return SetPlan{}, fmt.Errorf("invalid UAPI SET line at %d", index)
		}
		if key == "public_key" {
			inPeer = true
		}
		plan.Directives = append(plan.Directives, Directive{
			LineIndex: index, Key: key, Value: value, PeerSection: inPeer,
		})
	}
	return plan, nil
}

// ReadSetLines reads exactly one request from a persistent control stream.
// Passing a persistent *bufio.Reader preserves any subsequent requests that
// the underlying reader may already have buffered. Oversized lines are
// rejected while reading rather than allocated in full.
func ReadSetLines(r io.Reader) ([]string, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	total := 0
	var lines []string
	for {
		var line strings.Builder
		for {
			fragment, err := br.ReadSlice('\n')
			total += len(fragment)
			if total > maxSetBytes || line.Len()+len(fragment) > maxSetLineBytes {
				return nil, fmt.Errorf("UAPI SET request or line exceeds size limit")
			}
			line.Write(fragment)
			if err == nil {
				break
			}
			if err == bufio.ErrBufferFull {
				continue
			}
			if err == io.EOF {
				return nil, fmt.Errorf("UAPI SET missing terminating blank line: %w", io.ErrUnexpectedEOF)
			}
			return nil, err
		}
		value := strings.TrimSuffix(line.String(), "\n")
		value = strings.TrimSuffix(value, "\r")
		// UAPI keys and values are printable ASCII; a control byte (NUL, a
		// stray CR, escape sequences) is rejected at the framing layer.
		for i := 0; i < len(value); i++ {
			if value[i] < 0x20 || value[i] == 0x7f {
				return nil, fmt.Errorf("UAPI SET line contains a control character")
			}
		}
		lines = append(lines, value)
		if value == "" {
			return lines, nil
		}
	}
}

// NormalizeInProcessSet retains the historical convenience behavior for local
// callers while refusing multiple SETs in a single in-process call.
func NormalizeInProcessSet(body string) (string, error) {
	if term := strings.Index(body, "\n\n"); term >= 0 {
		if strings.TrimSpace(body[term+2:]) != "" {
			return "", fmt.Errorf("in-process SET includes data after blank terminator")
		}
	} else if strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	return body, nil
}
