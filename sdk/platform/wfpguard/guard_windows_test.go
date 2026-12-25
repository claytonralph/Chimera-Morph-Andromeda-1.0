// SPDX-License-Identifier: Apache-2.0

//go:build windows

package wfpguard

import (
	"testing"
)

func TestDefensiveFilterContract(t *testing.T) {
	for _, action := range []wtFwpActionType{cFWP_ACTION_BLOCK, cFWP_ACTION_PERMIT} {
		f := &wtFwpmFilter0{action: wtFwpmAction0{_type: action}}
		if err := validateDefensiveFilter(f); err != nil {
			t.Fatal(err)
		}
		f.flags = cFWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
		if err := validateDefensiveFilter(f); err == nil {
			t.Fatal("accepted policy-override flags")
		}
		f.flags = cFWPM_FILTER_FLAG_DISABLED
		if err := validateDefensiveFilter(f); err == nil {
			t.Fatal("accepted disabled filter")
		}
	}
	if err := validateDefensiveFilter(&wtFwpmFilter0{action: wtFwpmAction0{_type: cFWP_ACTION_CALLOUT_TERMINATING}}); err == nil {
		t.Fatal("accepted callout")
	}
	if err := validateDefensiveFilter(nil); err == nil {
		t.Fatal("accepted nil")
	}
}

// Readback tolerates only the engine's own index marker, alone.
func TestInstalledFilterContract(t *testing.T) {
	block := wtFwpmAction0{_type: cFWP_ACTION_BLOCK}
	for flags, want := range map[wtFwpmFilterFlags]bool{
		cFWPM_FILTER_FLAG_NONE:                                           true,
		cFWPM_FILTER_FLAG_INDEXED:                                        true,
		cFWPM_FILTER_FLAG_INDEXED | cFWPM_FILTER_FLAG_DISABLED:           false,
		cFWPM_FILTER_FLAG_INDEXED | cFWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT: false,
		cFWPM_FILTER_FLAG_DISABLED:                                       false,
		0x80000000:                                                       false,
	} {
		f := &wtFwpmFilter0{flags: flags, action: block}
		if err := validateInstalledFilter(f); (err == nil) != want {
			t.Errorf("flags %#x: %v", uint32(flags), err)
		}
		if f.flags != flags {
			t.Errorf("flags %#x changed by validation", uint32(flags))
		}
	}
	if err := validateDefensiveFilter(&wtFwpmFilter0{flags: cFWPM_FILTER_FLAG_INDEXED, action: block}); err == nil {
		t.Error("accepted an index marker on a filter to submit")
	}
	if err := validateInstalledFilter(nil); err == nil {
		t.Error("accepted nil")
	}
}

func TestWFPErrUsesTheLow32Bits(t *testing.T) {
	extended := ^uintptr(0)
	extended = extended<<16<<16 | 0x80320003 // sign-extended on 64-bit, plain on 32-bit
	for _, r1 := range []uintptr{0x80320003, extended} {
		if err := wfpErr(r1); err != errFilterNotFound {
			t.Errorf("%#x: got %v", r1, err)
		}
	}
	if err := wfpErr(0); err != nil {
		t.Error(err)
	}
}

func TestFilterKeysAreDistinctAndStable(t *testing.T) {
	seen := map[string]bool{}
	for n := range maxFilters {
		seen[filterKey(n).String()] = true
	}
	if len(seen) != maxFilters {
		t.Fatalf("%d distinct keys, want %d", len(seen), maxFilters)
	}
	if filterKey(0) != filterKeys || filterKey(1) == providerKey || filterKey(1) == sublayerKey {
		t.Fatal("filter keys overlap other objects")
	}
}
