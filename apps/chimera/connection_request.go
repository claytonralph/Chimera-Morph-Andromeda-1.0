// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package main

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
)

const maxConnectionRequestBytes = 1 << 20

var errConnectionRequest = errors.New("invalid connection request")

type connectionRequest struct {
	Config               string
	Interface            string
	RequireContinuousPQ  bool
	RequireFullTunnel    bool
	RequireNetguard      bool
	RequireDNSProtection bool
	RecordEndurance      bool
}

// Admit only one closed-schema object with unique, exact field names and
// correctly typed scalar values. No field may silently replace a protection
// requirement or be interpreted as a default because its value is null.
// Enforce the same byte limit as the HTTP owner, and check raw UTF-8 before
// JSON decoding can silently replace malformed bytes.
func readConnectionRequest(r io.Reader) (connectionRequest, error) {
	var req connectionRequest
	raw, err := readBoundedLocalInput(r, maxConnectionRequestBytes)
	defer clear(raw)
	if err != nil || len(raw) > maxConnectionRequestBytes || !jsontext.Value(raw).IsValid() {
		return connectionRequest{}, errConnectionRequest
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return connectionRequest{}, errConnectionRequest
	}
	seen := make(map[string]bool, 7)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return connectionRequest{}, errConnectionRequest
		}
		seen[name] = true
		value, err := d.Token()
		if err != nil {
			return connectionRequest{}, errConnectionRequest
		}
		var text *string
		var flag *bool
		switch name {
		case "config":
			text = &req.Config
		case "interface":
			text = &req.Interface
		case "require_continuous_pq":
			flag = &req.RequireContinuousPQ
		case "require_full_tunnel":
			flag = &req.RequireFullTunnel
		case "require_netguard":
			flag = &req.RequireNetguard
		case "require_dns_protection":
			flag = &req.RequireDNSProtection
		case "record_endurance":
			flag = &req.RecordEndurance
		default:
			return connectionRequest{}, errConnectionRequest
		}
		if text != nil {
			v, ok := value.(string)
			if !ok {
				return connectionRequest{}, errConnectionRequest
			}
			*text = v
		} else {
			v, ok := value.(bool)
			if !ok {
				return connectionRequest{}, errConnectionRequest
			}
			*flag = v
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || !seen["config"] {
		return connectionRequest{}, errConnectionRequest
	}
	if _, err := d.Token(); err != io.EOF {
		return connectionRequest{}, errConnectionRequest
	}
	return req, nil
}
