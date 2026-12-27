// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// V11.176: verify the *live rule expressions*, not just the default-drop
// chain. This verifier is deliberately strict: an unfamiliar nftables JSON
// representation fails closed. Native nftables-version compatibility and
// packet-capture testing remain mandatory release gates.
func policyMatch(left any, right any) any {
	return map[string]any{"match": map[string]any{"op": "==", "left": left, "right": right}}
}
func policyMeta(key string) any { return map[string]any{"meta": map[string]any{"key": key}} }
func policyPayload(protocol, field string) any {
	return map[string]any{"payload": map[string]any{"protocol": protocol, "field": field}}
}
func policyAccept() any               { return map[string]any{"accept": nil} }
func policyRule(matches ...any) []any { return append(matches, policyAccept()) }

func expectedPolicyExpressions(c Config) [][]any {
	rules := [][]any{policyRule(policyMatch(policyMeta("oifname"), "lo"))}
	if c.FullTunnel && !c.RouteIPv6 {
		rules = append(rules, policyRule(policyMatch(policyMeta("oifname"), c.Tunnel), policyMatch(policyMeta("nfproto"), "ipv4")))
	} else {
		rules = append(rules, policyRule(policyMatch(policyMeta("oifname"), c.Tunnel)))
	}
	if c.permitsNeighbourDiscovery() {
		rules = append(rules, []any{
			policyMatch(policyPayload("ip6", "nexthdr"), "ipv6-icmp"),
			map[string]any{"match": map[string]any{"op": "in", "left": policyPayload("icmpv6", "type"), "right": map[string]any{"set": []any{"nd-neighbor-solicit", "nd-neighbor-advert", "nd-router-solicit"}}}},
			policyAccept(),
		})
	}
	if c.AllowDHCP {
		rules = append(rules,
			policyRule(policyMatch(policyPayload("udp", "sport"), 68), policyMatch(policyPayload("udp", "dport"), 67), policyMatch(policyPayload("ip", "daddr"), "255.255.255.255")),
			policyRule(policyMatch(policyPayload("udp", "sport"), 546), policyMatch(policyPayload("udp", "dport"), 547), policyMatch(policyPayload("ip6", "daddr"), "ff02::1:2")),
		)
	}
	for _, e := range c.Endpoints {
		if e.Uplink == "" {
			continue
		}
		family := "ip"
		if familyFlag(e.IP) == "-6" {
			family = "ip6"
		}
		rules = append(rules, policyRule(
			policyMatch(policyMeta("skuid"), c.TransportUID),
			policyMatch(policyMeta("oifname"), e.Uplink),
			policyMatch(policyPayload(family, "daddr"), e.IP),
			policyMatch(policyPayload(e.Protocol, "dport"), int(e.Port)),
		))
	}
	return rules
}

// normalizeSet treats nftables' unordered set members as sets. All other
// expression members retain their exact semantic values and sequence.
func normalizePolicySet(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			normalizePolicySet(child)
			if k == "set" {
				if items, ok := child.([]any); ok {
					// nftables versions may spell ICMPv6 types as symbolic names
					// or their canonical numbers. Normalize only these exact
					// protocol-defined values; unknown types still fail closed.
					for i, member := range items {
						switch member {
						case "nd-router-solicit":
							items[i] = float64(133)
						case "nd-neighbor-solicit":
							items[i] = float64(135)
						case "nd-neighbor-advert":
							items[i] = float64(136)
						}
					}
					sort.Slice(items, func(i, j int) bool { return fmt.Sprint(items[i]) < fmt.Sprint(items[j]) })
				}
			}
		}
	case []any:
		for _, child := range x {
			normalizePolicySet(child)
		}
	}
}
func policyCanonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var generic any
	if err = json.Unmarshal(b, &generic); err != nil {
		return nil, err
	}
	normalizePolicySet(generic)
	// nftables 1.1.6 serializes anonymous ICMPv6 set membership with
	// equality rather than "in". Accept only that exact expression shape.
	// The subsequent exact comparison still checks every set member.
	if expressions, ok := generic.([]any); ok {
		for _, expr := range expressions {
			object, ok := expr.(map[string]any)
			if !ok || len(object) != 1 {
				continue
			}
			match, ok := object["match"].(map[string]any)
			if !ok || len(match) != 3 || match["op"] != "==" {
				continue
			}
			left, lok := match["left"].(map[string]any)
			right, rok := match["right"].(map[string]any)
			if !lok || !rok || len(left) != 1 || len(right) != 1 {
				continue
			}
			payload, ok := left["payload"].(map[string]any)
			if !ok || len(payload) != 2 || payload["protocol"] != "icmpv6" || payload["field"] != "type" {
				continue
			}
			if _, ok := right["set"].([]any); ok {
				match["op"] = "in"
			}
		}
	}
	return json.Marshal(generic)
}

func verifyLivePolicyJSON(raw []byte, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	var document struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return fmt.Errorf("invalid nftables JSON: %w", err)
	}
	var got [][]any
	table, chain := 0, 0
	for _, entry := range document.Nftables {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(entry, &obj); err != nil {
			return err
		}
		// Exactly one entry kind. Unknown or mixed objects are unsafe.
		if len(obj) != 1 {
			return errors.New("ambiguous nftables object in live policy")
		}
		for kind, data := range obj {
			switch kind {
			case "metainfo":
				continue
			case "table":
				var val struct{ Family, Name string }
				if err := json.Unmarshal(data, &val); err != nil {
					return err
				}
				if val.Family != "inet" || val.Name != Table {
					return errors.New("unexpected live firewall table")
				}
				table++
			case "chain":
				var val struct {
					Family, Table, Name, Type, Hook, Policy string
					Prio                                    int
				}
				if err := json.Unmarshal(data, &val); err != nil {
					return err
				}
				if val.Family != "inet" || val.Table != Table || val.Name != "output" || val.Type != "filter" || val.Hook != "output" || val.Policy != "drop" || val.Prio != -50 {
					return errors.New("unexpected live firewall chain")
				}
				chain++
			case "rule":
				var val struct {
					Family, Table, Chain string
					Expr                 []any
				}
				if err := json.Unmarshal(data, &val); err != nil {
					return err
				}
				if val.Family != "inet" || val.Table != Table || val.Chain != "output" || len(val.Expr) == 0 {
					return errors.New("malformed live firewall rule")
				}
				got = append(got, val.Expr)
			default:
				return fmt.Errorf("unrecognized nftables object %q", kind)
			}
		}
	}
	expected := expectedPolicyExpressions(c)
	if table != 1 || chain != 1 || len(got) != len(expected) {
		return fmt.Errorf("live firewall structure/rule count differs from policy: table=%d chain=%d rules=%d expected_rules=%d", table, chain, len(got), len(expected))
	}
	for i, rule := range got {
		actual, err := policyCanonical(rule)
		if err != nil {
			return err
		}
		want, err := policyCanonical(expected[i])
		if err != nil {
			return err
		}
		if !bytes.Equal(actual, want) {
			return fmt.Errorf("firewall rule %d diverges from configured allowlist", i+1)
		}
	}
	return nil
}

// VerifyGuardPolicy verifies exact chain, rule order and allowed expressions
// against the state-bound policy. The check is a snapshot, so a privileged
// actor can still modify nftables after verification.
func (o Operations) VerifyGuardPolicy(c Config) error {
	raw, err := o.run(nil, "nft", "-j", "list", "table", "inet", Table)
	if err != nil {
		return fmt.Errorf("cannot inspect live firewall policy: %w", err)
	}
	return verifyLivePolicyJSON([]byte(raw), c)
}
