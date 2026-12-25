// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"sync"
	"time"
)

// Compatibility wrappers exist in tests only. No unscoped completion or abort
// methods are present in the production journal API.
var testJournalTokens sync.Map

func tryBeginJournalTest(j *V1125Journal, now time.Time) bool {
	token := j.Reserve(now)
	if token == 0 {
		return false
	}
	testJournalTokens.Store(j, token)
	return true
}
func finishJournalTest(j *V1125Journal, in V1125Event, now time.Time) {
	if value, ok := testJournalTokens.LoadAndDelete(j); ok {
		j.FinishOwned(value.(uint64), in, now)
	}
}
