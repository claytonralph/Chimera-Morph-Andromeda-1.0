// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV11291NftRenderedIcmpv6NumericOrder(t *testing.T) {
	rules, err := valid().RenderNft()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules, "{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }") {
		t.Fatal("ICMPv6 types not canonical numeric order")
	}
}
func TestV11291NftSetOrderAndCanonicalTypeAliases(t *testing.T) {
	c := valid()
	src := v11176MockPolicyJSON(c)
	var doc map[string][]map[string]any
	if err := json.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatal(err)
	}
	rule := doc["nftables"][5]["rule"].(map[string]any)
	expr := rule["expr"].([]any)
	set := expr[1].(map[string]any)["match"].(map[string]any)["right"].(map[string]any)
	set["set"] = []any{float64(136), "nd-router-solicit", float64(135)}
	b, _ := json.Marshal(doc)
	if err := verifyLivePolicyJSON(b, c); err != nil {
		t.Fatalf("equivalent nft ICMPv6 type aliases rejected: %v", err)
	}
	for _, bad := range [][]any{
		{float64(135), float64(136), float64(137)},
		{float64(133), float64(133), float64(136)},
		{float64(133), float64(135), float64(136), float64(128)},
	} {
		set["set"] = bad
		b, _ = json.Marshal(doc)
		if err := verifyLivePolicyJSON(b, c); err == nil {
			t.Fatalf("accepted broadened or duplicate nft ICMPv6 set: %v", bad)
		}
	}
}
