// SPDX-License-Identifier: Apache-2.0

package mobilityruntime

import (
	"errors"
	"testing"
)

type unreachableEntropy struct{}

func (unreachableEntropy) Read([]byte) (int, error) { return 0, errors.New("entropy down") }

func TestScheduledSelectionAuthorityAndEntropy(t *testing.T) {
	base := ScheduledSelection{Current: "192.0.2.1:51820", Candidates: []string{"192.0.2.1:51820", "192.0.2.1:51821", "192.0.2.2:51820"}, HasSession: true}
	if got := SelectScheduledPort(base); got.Index != 1 || !got.EntropySuccess || got.EntropyFailure {
		t.Fatalf("eligible same-IP port: %+v", got)
	}
	blocked := base
	blocked.Blocked = true
	if got := SelectScheduledPort(blocked); got.Index != -1 || got.Status != "" {
		t.Fatalf("blocked policy: %+v", got)
	}
	withoutSession := base
	withoutSession.HasSession = false
	if got := SelectScheduledPort(withoutSession); got.Index != -1 || got.Status != "no_session" {
		t.Fatalf("no established session: %+v", got)
	}
	pending := base
	pending.HopInFlight = true
	if got := SelectScheduledPort(pending); got.Index != -1 || !got.EntropySuccess {
		t.Fatalf("pending transition: %+v", got)
	}
	entropyDown := base
	entropyDown.Candidates = append(append([]string(nil), base.Candidates...), "192.0.2.1:51822")
	entropyDown.Entropy = unreachableEntropy{}
	if got := SelectScheduledPort(entropyDown); got.Index != -1 || got.Status != "failed_entropy" || !got.EntropyFailure {
		t.Fatalf("entropy must fail closed: %+v", got)
	}
	noAlternate := base
	noAlternate.Candidates = []string{"192.0.2.1:51820", "192.0.2.2:51820"}
	if got := SelectScheduledPort(noAlternate); got.Index != -1 || got.EntropyFailure {
		t.Fatalf("no same-IP port: %+v", got)
	}
}
