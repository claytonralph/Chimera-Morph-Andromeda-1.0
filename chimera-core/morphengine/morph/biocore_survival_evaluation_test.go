// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func v99Fixture(t *testing.T) (*V99Evaluator, V93Scope, time.Time) {
	t.Helper()
	var net V75NetworkID
	net[0] = 99
	scope := V93Scope{Network: net, Epoch: 99}
	ev, err := NewV99Evaluator(scope)
	if err != nil {
		t.Fatal(err)
	}
	return ev, scope, time.Unix(1800000000, 0)
}
func v99Case(scope V93Scope, at time.Time, sequence uint64, origin V99Origin, condition V99Condition, decision V98Decision) V99Case {
	return V99Case{Scope: scope, At: at, Sequence: sequence, Origin: origin, Condition: condition,
		Advice: V98Advice{Scope: scope, At: at, Decision: decision, StudyClass: 2, LiveAuthority: "none"}}
}
func TestV99ConditionMatrix(t *testing.T) {
	conditions := []struct {
		condition V99Condition
		allowed   V98Decision
		denied    V98Decision
	}{
		{V99Unknown, V98CollectEvidence, V98StudyStrategies},
		{V99Stable, V98StudyStrategies, V98StudyRecovery},
		{V99Degraded, V98StudyRecovery, V98StudyStrategies},
		{V99SizeConstrained, V98StudyPathSize, V98StudyStrategies},
		{V99Conflicting, V98InvestigateDisagreement, V98StudyStrategies},
		{V99GuardTripped, V98HoldBaseline, V98CollectEvidence},
	}
	for _, tc := range conditions {
		good, _, _ := v99Classify(tc.condition, tc.allowed)
		bad, _, _ := v99Classify(tc.condition, tc.denied)
		if !good || bad {
			t.Fatalf("condition=%v accepted=%t rejected=%t", tc.condition, good, bad)
		}
	}
}
func TestV99SeparateOriginsAndNoFabricatedCertification(t *testing.T) {
	e, scope, start := v99Fixture(t)
	a := v94Authority()
	synthetic := v99Case(scope, start, 1, V99Synthetic, V99Stable, V98StudyRecovery)
	f, err := e.Record(a, synthetic)
	if err != nil || !f.FalseAlarm || f.Compatible {
		t.Fatal(f, err)
	}
	supplied := v99Case(scope, start.Add(time.Second), 2, V99ExternallySupplied, V99GuardTripped, V98StudyStrategies)
	f, err = e.Record(a, supplied)
	if err != nil || !f.MissedGuard {
		t.Fatal(f, err)
	}
	s := e.Summary()
	if s.Total != 2 || s.Synthetic.FalseAlarms != 1 || s.ExternallySupplied.MissedGuards != 1 || s.OutcomesVerified || s.LiveAuthority != "none" {
		t.Fatalf("bad summary %+v", s)
	}
	history := e.Findings()
	history[0].Reason = "falsified"
	if e.Findings()[0].Reason == "falsified" {
		t.Fatal("history exposed internal buffer")
	}
}
func TestV99ReplayScopeAuthorityAndStaleness(t *testing.T) {
	e, scope, now := v99Fixture(t)
	a := v94Authority()
	good := v99Case(scope, now, 1, V99Synthetic, V99Degraded, V98StudyRecovery)
	if _, err := e.Record(a, good); err != nil {
		t.Fatal(err)
	}
	cases := []V99Case{good}
	wrongScope := good
	wrongScope.Sequence = 2
	wrongScope.At = now.Add(time.Second)
	wrongScope.Advice.At = wrongScope.At
	wrongScope.Scope.Epoch++
	cases = append(cases, wrongScope)
	wrongAdvice := wrongScope
	wrongAdvice.Scope = scope
	wrongAdvice.Advice.Scope.Epoch++
	cases = append(cases, wrongAdvice)
	future := v99Case(scope, now.Add(2*time.Second), 2, V99Synthetic, V99Stable, V98StudyStrategies)
	future.Advice.At = future.At.Add(time.Second)
	cases = append(cases, future)
	stale := v99Case(scope, now.Add(time.Hour), 2, V99Synthetic, V99Stable, V98StudyStrategies)
	stale.Advice.At = now
	cases = append(cases, stale)
	badOrigin := v99Case(scope, now.Add(time.Second), 2, 99, V99Stable, V98StudyStrategies)
	cases = append(cases, badOrigin)
	forgedAuthority := v99Case(scope, now.Add(time.Second), 2, V99Synthetic, V99Stable, V98StudyStrategies)
	forgedAuthority.Advice.LiveAuthority = "live"
	cases = append(cases, forgedAuthority)
	for _, tc := range cases {
		if _, err := e.Record(a, tc); !errors.Is(err, ErrV99Rejected) {
			t.Fatalf("accepted invalid %+v: %v", tc, err)
		}
	}
	if e.Summary().Total != 1 {
		t.Fatal("invalid sample altered history")
	}
	accepted := v99Case(scope, now.Add(time.Second), 2, V99Synthetic, V99Stable, V98StudyStrategies)
	if _, err := e.Record(a, accepted); err != nil {
		t.Fatal("invalid sample poisoned admission", err)
	}
	bad := a
	bad.OperatorApproved = false
	if _, err := e.Record(bad, v99Case(scope, now.Add(2*time.Second), 3, V99Synthetic, V99Stable, V98StudyStrategies)); !errors.Is(err, ErrV99Rejected) {
		t.Fatal("authority revoke", err)
	}
	if _, err := e.Record(a, v99Case(scope, now.Add(3*time.Second), 4, V99Synthetic, V99Stable, V98StudyStrategies)); err == nil {
		t.Fatal("revived after authority loss")
	}
}
func TestV99GuardCannotOverrideBaselineAndStableFlapping(t *testing.T) {
	e, scope, now := v99Fixture(t)
	a := v94Authority()
	a.GuardActive = true
	if _, err := e.Record(a, v99Case(scope, now, 1, V99Synthetic, V99Stable, V98StudyRecovery)); err == nil {
		t.Fatal("guard allowed study recommendation")
	}
	if _, err := e.Record(a, v99Case(scope, now, 1, V99Synthetic, V99GuardTripped, V98HoldBaseline)); err != nil {
		t.Fatal(err)
	}
	a.GuardActive = false
	choices := []V98Decision{V98StudyStrategies, V98CollectEvidence, V98StudyStrategies, V98CollectEvidence}
	for i, decision := range choices {
		at := now.Add(time.Duration(i+1) * 300 * time.Millisecond)
		if _, err := e.Record(a, v99Case(scope, at, uint64(i+2), V99Synthetic, V99Stable, decision)); err != nil {
			t.Fatal(err)
		}
	}
	s := e.Summary().Synthetic
	if s.Transitions != 4 || s.RapidSwitches != 3 {
		t.Fatalf("wrong flapping metrics %+v", s)
	}
}
func TestV99BoundedHistoryAndStopUnderConcurrency(t *testing.T) {
	e, scope, start := v99Fixture(t)
	a := v94Authority()
	for i := uint64(1); i <= V99MaxRecords+20; i++ {
		if _, err := e.Record(a, v99Case(scope, start.Add(time.Duration(i)*time.Millisecond), i, V99Synthetic, V99Stable, V98CollectEvidence)); err != nil {
			t.Fatal(err)
		}
	}
	if len(e.Findings()) != V99MaxRecords || e.Summary().Total != V99MaxRecords+20 {
		t.Fatal("broken bounded history")
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				_ = e.Summary()
				_ = e.Findings()
			}
		}()
	}
	wg.Add(1)
	go func() { defer wg.Done(); e.Stop() }()
	wg.Wait()
	if len(e.Findings()) != 0 {
		t.Fatal("stop left history")
	}
	if _, err := e.Record(a, v99Case(scope, start.Add(time.Hour), 500, V99Synthetic, V99Stable, V98CollectEvidence)); err == nil {
		t.Fatal("stopped evaluator accepted sample")
	}
}

func FuzzV99NoMalformedPromotion(f *testing.F) {
	f.Add(uint8(1), uint8(1), uint64(1))
	f.Add(uint8(200), uint8(9), uint64(0))
	f.Fuzz(func(t *testing.T, o, c uint8, n uint64) {
		e, scope, now := v99Fixture(t)
		item := v99Case(scope, now, n, V99Origin(o), V99Condition(c), V98StudyStrategies)
		_, err := e.Record(v94Authority(), item)
		if err != nil && e.Summary().Total != 0 {
			t.Fatal("rejected malformed case updated counters")
		}
	})
}
