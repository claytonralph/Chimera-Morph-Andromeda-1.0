// SPDX-License-Identifier: Apache-2.0

// Package devicepolicy provides core policy that does not depend on the upstream device.
package devicepolicy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const MaxAuxiliaryPorts = 3

// ParseAuxiliaryPorts validates and canonicalizes receive-only listener ports.
func ParseAuxiliaryPorts(raw string) ([]uint16, error) {
	if raw == "" {
		return nil, nil
	}
	fields := strings.Split(raw, ",")
	if len(fields) > MaxAuxiliaryPorts {
		return nil, fmt.Errorf("at most %d auxiliary ports are supported", MaxAuxiliaryPorts)
	}
	ports := make([]uint16, 0, len(fields))
	for _, field := range fields {
		if field == "" || strings.TrimSpace(field) != field {
			return nil, fmt.Errorf("invalid auxiliary port %q", field)
		}
		n, err := strconv.ParseUint(field, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("invalid auxiliary port %q", field)
		}
		port := uint16(n)
		if slices.Contains(ports, port) {
			return nil, fmt.Errorf("duplicate auxiliary port %d", port)
		}
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return ports, nil
}
