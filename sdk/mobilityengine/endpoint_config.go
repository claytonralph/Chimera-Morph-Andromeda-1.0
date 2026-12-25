// SPDX-License-Identifier: Apache-2.0

package mobilityengine

import (
	"fmt"
	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/devicepolicy"
	"strconv"
)

func ValidateEndpointOperations(resolve Resolver, operations []EndpointOperation) error {
	var pool []string
	var selected *int
	var enable *bool
	var havePeer, havePool, hasOrdinaryEndpoint bool
	// A replace_peers line destroys all existing peer configuration before
	// subsequent public_key sections are applied. Never validate commands
	// against an endpoint pool that will already have been deleted.
	var replacedPeers bool
	deletedPeers := make(map[string]bool)
	// V11.194: preflight must see the endpoint pool produced by each earlier
	// section for the same peer in this SET. Reloading only live device state
	// can approve an invalid selection after a pool shrink, or reject a valid
	// selection after a pool expansion. This is read-only staging, NOT an
	// atomic apply/rollback mechanism.
	stagedPools := make(map[string][]string)
	var selectedPeer string
	var sectionRemoved, sectionCreated bool
	var ipVerified *bool
	var hopSeconds *int
	var ipRandomSeconds *int
	var ipProbe *int
	validate := func() error {
		if !havePeer {
			return nil
		}
		if hasOrdinaryEndpoint && (havePool || selected != nil || enable != nil || ipVerified != nil || hopSeconds != nil || ipRandomSeconds != nil || ipProbe != nil) {
			return fmt.Errorf("endpoint= cannot be combined with mobility changes for the same peer")
		}
		if selected != nil && (*selected < 0 || *selected >= len(pool)) {
			return fmt.Errorf("endpoint select index outside configured pool")
		}
		if enable != nil && *enable && len(pool) < 2 {
			return fmt.Errorf("automatic failover needs at least two candidates")
		}
		if ipVerified != nil && *ipVerified {
			if enable != nil && *enable {
				return fmt.Errorf("verified IP failover conflicts with legacy failover")
			}
			if !devicepolicy.PoolHasDifferentIP(pool) {
				return fmt.Errorf("verified IP failover needs a distinct-IP candidate")
			}
		}
		if ipRandomSeconds != nil && *ipRandomSeconds != 0 {
			if enable != nil && *enable || ipVerified != nil && *ipVerified || hopSeconds != nil && *hopSeconds != 0 {
				return fmt.Errorf("random IP schedule conflicts with other automatic mobility modes")
			}
			if !devicepolicy.PoolHasDifferentIP(pool) {
				return fmt.Errorf("random IP schedule needs distinct IP candidates")
			}
		}
		if hopSeconds != nil && *hopSeconds != 0 {
			if enable != nil && *enable || ipVerified != nil && *ipVerified {
				return fmt.Errorf("scheduled hop conflicts with automatic IP failover")
			}
			if !devicepolicy.PoolHasSameIPPorts(pool) {
				return fmt.Errorf("scheduled hop requires two ports on a configured IP")
			}
		}
		if ipProbe != nil && (*ipProbe < 0 || *ipProbe >= len(pool)) {
			return fmt.Errorf("invalid IP probe index")
		}
		return nil
	}
	commitSection := func() error {
		if err := validate(); err != nil {
			return err
		}
		if havePeer && !sectionRemoved {
			stagedPools[selectedPeer] = append([]string(nil), pool...)
		}
		return nil
	}
	for _, operation := range operations {
		key, value := operation.Kind, operation.Value
		if key < SelectPeer || key > SetAutomaticFailover {
			return fmt.Errorf("unknown endpoint operation")
		}
		if key == SelectPeer {
			if err := commitSection(); err != nil {
				return err
			}
			havePeer, havePool, hasOrdinaryEndpoint = true, false, false
			sectionRemoved, sectionCreated = false, false
			selected, enable, ipVerified, hopSeconds, ipRandomSeconds, ipProbe = nil, nil, nil, nil, nil, nil
			pool = nil
			if resolve == nil {
				return fmt.Errorf("missing peer resolver")
			}
			view, err := resolve(value)
			if err != nil {
				return err
			}
			if view.ID == "" {
				return fmt.Errorf("missing resolved peer identity")
			}
			selectedPeer = view.ID
			if staged, ok := stagedPools[view.ID]; ok {
				pool = append(pool, staged...)
			} else if view.Exists && !replacedPeers && !deletedPeers[view.ID] {
				pool = append(pool, view.Candidates...)
			} else {
				sectionCreated = true
			}
			continue
		}
		if key == ReplacePeers {
			replacedPeers = true
			clear(stagedPools)
			continue
		}
		if key == RemovePeer && havePeer && value == "true" {
			deletedPeers[selectedPeer] = true
			sectionRemoved = true
			delete(stagedPools, selectedPeer)
		}
		if key == UpdateExistingPeer && havePeer && value == "true" && sectionCreated {
			// The SET handler discards a newly created peer on update_only.
			sectionRemoved = true
			deletedPeers[selectedPeer] = true
			delete(stagedPools, selectedPeer)
		}
		if !havePeer {
			continue
		}
		switch key {
		case SetEndpoint:
			hasOrdinaryEndpoint = true
		case SetCandidatePool:
			var err error
			pool, err = devicepolicy.ParseEndpointPool(value, 8)
			if err != nil {
				return err
			}
			havePool = true
		case SelectCandidate:
			n, err := strconv.Atoi(value)
			if err != nil {
				return err
			}
			if n < 0 || n >= len(pool) {
				return fmt.Errorf("endpoint select index outside configured pool at application time")
			}
			selected = &n
		case SetVerifiedFailover:
			b, err := strconv.ParseBool(value)
			if err != nil {
				return err
			}
			ipVerified = &b
		case SetPortSchedule:
			n, err := strconv.Atoi(value)
			if err != nil || (n != 0 && (n < 30 || n > 3600)) {
				return fmt.Errorf("hop interval must be 0 or 30..3600 seconds")
			}
			hopSeconds = &n
		case SetIPSchedule:
			n, err := strconv.Atoi(value)
			if err != nil || (n != 0 && (n < 30 || n > 3600)) {
				return fmt.Errorf("random IP interval must be 0 or 30..3600 seconds")
			}
			ipRandomSeconds = &n
		case SetProbeIndex:
			n, err := strconv.Atoi(value)
			if err != nil {
				return err
			}
			ipProbe = &n
		case SetAutomaticFailover:
			b, err := strconv.ParseBool(value)
			if err != nil {
				return err
			}
			if b && len(pool) < 2 {
				return fmt.Errorf("automatic failover needs at least two candidates at application time")
			}
			enable = &b
		}
	}
	return commitSection()
}
