// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import "testing"

// The V10.1 cognitive bridge previously consumed receive-only V93 records,
// making V104's offline-template gate unreachable on an actual send path.
func TestV1158SocketBridgeFeedsRealFusionWithoutPeerClaims(t *testing.T) {
	observer, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	if err = observer.Configure(true); err != nil {
		t.Fatal(err)
	}
	defer observer.Configure(false)
	observer.ObserveValidatedReceiveBatch(1)
	before, err := observer.FusedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if before.Assessment.LocalAccepted || before.Assessment.PeerClaimPresent {
		t.Fatal("receive improperly promoted", before)
	}
	observer.ObserveVerifiedLocalSend(true)
	after, err := observer.FusedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !after.Assessment.LocalAccepted || after.Assessment.PeerClaimPresent || after.Assessment.Disposition != V932LocalReporting {
		t.Fatalf("socket provenance incorrect: %+v", after)
	}
	advice := V1012AssessReadOnly(after)
	if advice.Advice.Mode != "study" || advice.Advice.Context != V94LocalReporting || advice.Advice.LiveAuthority != "none" {
		t.Fatalf("actual fusion not available for research: %+v", advice)
	}
	observer.ObserveVerifiedLocalSend(false)
	failure, err := observer.FusedSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if failure.Assessment.LocalAccepted || !failure.Assessment.LocalError || failure.Assessment.Disposition != V932Caution {
		t.Fatal(failure)
	}
	if err = observer.Configure(false); err != nil {
		t.Fatal(err)
	}
	observer.ObserveVerifiedLocalSend(true)
	cleared, err := observer.FusedSnapshot()
	if err != nil || cleared.Enabled {
		t.Fatal("old socket evidence survived shutdown", cleared, err)
	}
}
