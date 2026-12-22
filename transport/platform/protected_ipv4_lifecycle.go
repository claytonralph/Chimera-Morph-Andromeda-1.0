// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"context"
	"errors"
	"fmt"
)

// ProtectedIPv4Stage is one owner-controlled operation. Apply must return a
// compensating action whenever its effects can be safely undone, including on
// partial failure. A nil action after Apply is called means ownership is
// unconfirmed. Compensation must have its own deadline, independent of ctx.
// Verify must read back the effective state rather than assume Apply succeeded.
// The caller supplies real native operations; this contract grants no authority.
type ProtectedIPv4Stage struct {
	Apply  func(ctx context.Context) (undo func() error, err error)
	Verify func(ctx context.Context) error
}

// ProtectedIPv4Stages separates protection from routing and DNS ownership.
// Guard must enforce the existing protection policy, including traffic outside
// the supported address family. Routes and DNS must touch only owned settings.
type ProtectedIPv4Stages struct {
	Guard  ProtectedIPv4Stage
	Routes ProtectedIPv4Stage
	DNS    ProtectedIPv4Stage
}

// ConfigureProtectedIPv4 orders a protected IPv4 network transaction. This is
// platform lifecycle plumbing, not a native firewall or route implementation.
// The admission owner remains responsible for granting access to native stages.
// Protection must be installed and verified before changing routes or DNS.
// On failure or disconnect, keep protection in place if any network state
// cannot be restored. Cleanup executes at most once and preserves its outcome.
func ConfigureProtectedIPv4(ctx context.Context, stages ProtectedIPv4Stages) (func() error, error) {
	if ctx == nil {
		return nil, errors.New("protected IPv4 context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ordered := []struct {
		name  string
		stage ProtectedIPv4Stage
	}{{"guard", stages.Guard}, {"routes", stages.Routes}, {"DNS", stages.DNS}}
	for _, s := range ordered {
		if s.stage.Apply == nil || s.stage.Verify == nil {
			return nil, fmt.Errorf("protected IPv4 %s owner unavailable", s.name)
		}
	}
	var undo [3]func() error
	var attempted [3]bool
	cleanup := onceCleanup(func() error {
		var failures []error
		// Always try both network compensations, even if one fails. Never
		// remove the guard unless both outcomes are known to be clean.
		for i := 2; i >= 1; i-- {
			if !attempted[i] {
				continue
			}
			if undo[i] == nil {
				failures = append(failures, fmt.Errorf("%s ownership unconfirmed", ordered[i].name))
				continue
			}
			if err := undo[i](); err != nil {
				failures = append(failures, fmt.Errorf("restore %s: %w", ordered[i].name, err))
			}
		}
		if len(failures) != 0 {
			return errors.Join(errors.New("protected IPv4 guard release withheld; network restoration unconfirmed"), errors.Join(failures...))
		}
		if attempted[0] {
			if undo[0] == nil {
				return errors.New("protected IPv4 guard ownership unconfirmed")
			}
			if err := undo[0](); err != nil {
				return fmt.Errorf("release protected IPv4 guard: %w", err)
			}
		}
		return nil
	})
	fail := func(cause error) (func() error, error) {
		return nil, SetupFailure(cause, cleanup())
	}
	for i, s := range ordered {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if i > 0 {
			if err := stages.Guard.Verify(ctx); err != nil {
				return fail(fmt.Errorf("protected IPv4 guard readback before %s: %w", s.name, err))
			}
		}
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		attempted[i] = true
		var err error
		undo[i], err = s.stage.Apply(ctx)
		if err != nil {
			return fail(fmt.Errorf("apply protected IPv4 %s: %w", s.name, err))
		}
		if undo[i] == nil {
			return fail(fmt.Errorf("protected IPv4 %s returned no ownership receipt", s.name))
		}
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := s.stage.Verify(ctx); err != nil {
			return fail(fmt.Errorf("verify protected IPv4 %s: %w", s.name, err))
		}
	}
	// Reconfirm the complete state, including the guard, before handing
	// ownership to the session. A later loss requires a native monitor.
	for _, s := range ordered {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := s.stage.Verify(ctx); err != nil {
			return fail(fmt.Errorf("confirm protected IPv4 %s: %w", s.name, err))
		}
	}
	// Route and DNS readback may block. Do not publish a session whose
	// guard was lost during those checks. This is not a continuous monitor.
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if err := stages.Guard.Verify(ctx); err != nil {
		return fail(fmt.Errorf("final protected IPv4 guard readback: %w", err))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	return cleanup, nil
}
