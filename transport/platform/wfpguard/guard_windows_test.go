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
