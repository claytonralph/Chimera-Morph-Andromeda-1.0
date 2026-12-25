// SPDX-License-Identifier: Apache-2.0

package devicepolicy

import (
	"fmt"
	"slices"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

// Shared probe values are aliases to the stable contracts module. The device
// adapter still owns the actual socket probes and platform handles.
type ResourceProbeKind = contracts.ResourceProbeKind
type ResourceProbe = contracts.ResourceProbe

const (
	ProbePrimaryUDP   = contracts.ProbePrimaryUDP
	ProbeAuxiliaryUDP = contracts.ProbeAuxiliaryUDP
	ProbeFirewallMark = contracts.ProbeFirewallMark
)

// ResourceOperationKind describes a typed request, not backend wire syntax.
type ResourceOperationKind uint8

const (
	ChangePrimaryPort ResourceOperationKind = iota + 1
	ChangeAuxiliaryPorts
	ChangeSocketMark
)

// ResourceOperation is the decoded resource request. Adapters own decoding;
// Core validates typed values again before producing a read-only probe plan.
type ResourceOperation struct {
	Kind  ResourceOperationKind
	Port  uint16
	Ports []uint16
	Mark  uint32
}

func validatedPorts(ports []uint16) ([]uint16, error) {
	if len(ports) > MaxAuxiliaryPorts {
		return nil, fmt.Errorf("too many auxiliary ports")
	}
	out := slices.Clone(ports)
	slices.Sort(out)
	for i, p := range out {
		if p == 0 || (i > 0 && p == out[i-1]) {
			return nil, fmt.Errorf("invalid or duplicate auxiliary port")
		}
	}
	return out, nil
}

// CheckListenerChanges enforces the original split-update and conflict policy
// on typed operations, without reading SET keys or acquiring sockets.
func CheckListenerChanges(operations []ResourceOperation, primary uint16, oldExtra []uint16) error {
	var extra []uint16
	updateExtra, updatePrimary := false, false
	for _, op := range operations {
		switch op.Kind {
		case ChangePrimaryPort:
			if updatePrimary {
				return fmt.Errorf("duplicate primary port update")
			}
			updatePrimary = true
			primary = op.Port
		case ChangeAuxiliaryPorts:
			if updateExtra {
				return fmt.Errorf("duplicate auxiliary port update")
			}
			updateExtra = true
			extra = op.Ports
		case ChangeSocketMark:
			// Marks are independent of the listener conflict policy.
		default:
			return fmt.Errorf("unknown resource operation")
		}
	}
	if updatePrimary && updateExtra {
		return fmt.Errorf("update primary and auxiliary ports in separate requests")
	}
	if updateExtra {
		ports, err := validatedPorts(extra)
		if err != nil {
			return err
		}
		if primary != 0 && slices.Contains(ports, primary) {
			return fmt.Errorf("primary port conflicts with auxiliary listener")
		}
	} else if updatePrimary && primary != 0 && slices.Contains(oldExtra, primary) {
		return fmt.Errorf("primary port conflicts with existing auxiliary listener")
	}
	return nil
}

// PlanResourceProbes preserves request order and the original snapshot-based
// availability checks; it grants neither socket ownership nor atomicity.
func PlanResourceProbes(operations []ResourceOperation, currentPort uint16, currentMark uint32, currentExtra []uint16, kernelBind bool) ([]ResourceProbe, error) {
	var plan []ResourceProbe
	for _, op := range operations {
		switch op.Kind {
		case ChangePrimaryPort:
			if op.Port != 0 && op.Port != currentPort {
				plan = append(plan, ResourceProbe{Kind: ProbePrimaryUDP, Port: op.Port, Mark: currentMark})
			}
		case ChangeAuxiliaryPorts:
			ports, err := validatedPorts(op.Ports)
			if err != nil {
				return nil, err
			}
			for _, p := range ports {
				if !slices.Contains(currentExtra, p) {
					plan = append(plan, ResourceProbe{Kind: ProbeAuxiliaryUDP, Port: p, Mark: currentMark})
				}
			}
		case ChangeSocketMark:
			if kernelBind && op.Mark != 0 && op.Mark != currentMark {
				plan = append(plan, ResourceProbe{Kind: ProbeFirewallMark, Mark: op.Mark})
			}
		default:
			return nil, fmt.Errorf("unknown resource operation")
		}
	}
	return plan, nil
}
