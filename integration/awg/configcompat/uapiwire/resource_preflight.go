// SPDX-License-Identifier: Apache-2.0

// Split from Chimera devicepolicy resource and listener preflight.
package uapiwire

import (
	"chimera.dev/devicepolicy"
	"strconv"
	"strings"
)

// Decode only resource fields. For listener-only validation, preserve the
// original blank-line terminator and ignore unrelated mark directives.
func decodeResources(lines []string, listenerOnly bool) ([]devicepolicy.ResourceOperation, error) {
	var out []devicepolicy.ResourceOperation
	for _, line := range lines {
		if line == "" && listenerOnly {
			break
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		var op devicepolicy.ResourceOperation
		switch key {
		case "listen_port":
			n, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return nil, err
			}
			op.Kind = devicepolicy.ChangePrimaryPort
			op.Port = uint16(n)
		case "chimera_listen_extra_ports":
			p, err := devicepolicy.ParseAuxiliaryPorts(value)
			if err != nil {
				return nil, err
			}
			op.Kind = devicepolicy.ChangeAuxiliaryPorts
			op.Ports = p
		case "fwmark":
			if listenerOnly {
				continue
			}
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return nil, err
			}
			op.Kind = devicepolicy.ChangeSocketMark
			op.Mark = uint32(n)
		default:
			continue
		}
		out = append(out, op)
	}
	return out, nil
}
func CheckListenerPortSET(lines []string, primary uint16, oldExtra []uint16) error {
	ops, err := decodeResources(lines, true)
	if err != nil {
		return err
	}
	return devicepolicy.CheckListenerChanges(ops, primary, oldExtra)
}
func PlanResourcePreflight(lines []string, currentPort uint16, currentMark uint32, currentExtra []uint16, kernelBind bool) ([]devicepolicy.ResourceProbe, error) {
	ops, err := decodeResources(lines, false)
	if err != nil {
		return nil, err
	}
	return devicepolicy.PlanResourceProbes(ops, currentPort, currentMark, currentExtra, kernelBind)
}
