// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
// Package faultlab provides deterministic, in-memory test fixtures. It must not
// be linked into production networking paths. No fixture changes OS resources.
package faultlab

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const (
	MaxSteps = 100000
	MaxSpan  = 7 * 24 * time.Hour
)

var ErrScenario = errors.New("invalid fault scenario")

// Step is an ordered observation or injected action at a virtual time offset.
// Equal offsets execute in slice order. Actions must be synchronous and bounded;
// Run cannot interrupt a callback that fails to return. No wall-clock waits.
type Step struct {
	At   time.Duration
	Name string
	Do   func(time.Time) error
}

type Record struct {
	Index  int
	At     time.Duration
	Name   string
	Passed bool
}

// StepError identifies the first failing step; later steps never execute.
type StepError struct {
	Index int
	Name  string
	Cause error
}

func (e *StepError) Error() string {
	return fmt.Sprintf("fault scenario step %d (%s): %v", e.Index, e.Name, e.Cause)
}
func (e *StepError) Unwrap() error { return e.Cause }

// Run validates the entire script before executing it, then advances only the
// supplied virtual timestamps. Cancellation is checked between actions. The
// returned trace records attempted steps only, including the first failed step.
// The caller owns action side effects and any cleanup. No goroutines are started.
func Run(ctx context.Context, start time.Time, script []Step) ([]Record, error) {
	if ctx == nil || start.IsZero() || len(script) == 0 || len(script) > MaxSteps {
		return nil, ErrScenario
	}
	// Snapshot the script before any action runs; actions may mutate their own data.
	steps := append([]Step(nil), script...)
	var previous time.Duration
	for i, step := range steps {
		if step.At < previous || step.At > MaxSpan || step.Name == "" || len(step.Name) > 96 || step.Do == nil {
			return nil, fmt.Errorf("%w: step %d", ErrScenario, i)
		}
		previous = step.At
	}
	trace := make([]Record, 0, len(steps))
	for i, step := range steps {
		if err := ctx.Err(); err != nil {
			return trace, err
		}
		err := step.Do(start.Add(step.At))
		trace = append(trace, Record{Index: i, At: step.At, Name: step.Name, Passed: err == nil})
		if err != nil {
			return trace, &StepError{Index: i, Name: step.Name, Cause: err}
		}
	}
	return trace, ctx.Err()
}
