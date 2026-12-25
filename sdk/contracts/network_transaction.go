// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package contracts

import (
	"errors"
	"sync"
)

// NetworkRollbackError distinguishes a setup failure from unconfirmed
// compensation. It conveys no authority to alter native resources.
type NetworkRollbackError struct{ cause error }

func (e *NetworkRollbackError) Error() string { return "network rollback failed: " + e.cause.Error() }
func (e *NetworkRollbackError) Unwrap() error { return e.cause }

// NetworkSetupFailure preserves setup and compensation causes separately.
func NetworkSetupFailure(cause, rollback error) error {
	if rollback == nil {
		return cause
	}
	return errors.Join(cause, &NetworkRollbackError{cause: rollback})
}

// OnceNetworkCleanup consumes a single resource-lifetime cleanup attempt.
// A panic or Goexit is not success: subsequent calls return uncertainty and
// must not repeat native actions. The original interruption still propagates.
func OnceNetworkCleanup(cleanup func() error) func() error {
	var once sync.Once
	result := errors.New("network cleanup completion unconfirmed")
	return func() error {
		once.Do(func() {
			if cleanup != nil {
				result = cleanup()
			}
		})
		return result
	}
}

// FinishNetworkSetup normalises the executor's ownership transfer. Even a
// failed acquisition may transfer partial resources that require compensation.
func FinishNetworkSetup(cleanup func() error, setupErr error) (func() error, error) {
	if cleanup != nil {
		cleanup = OnceNetworkCleanup(cleanup)
	}
	if setupErr != nil {
		if cleanup != nil {
			return nil, NetworkSetupFailure(setupErr, cleanup())
		}
		return nil, setupErr
	}
	if cleanup == nil {
		return nil, NetworkSetupFailure(errors.New("network configurator returned no cleanup"), errors.New("native network state unverified"))
	}
	return cleanup, nil
}

// ApplyNetworkPlan delegates an already-authorised resource plan. It does not
// admit a profile, create an interface or grant network/protection privileges.
func ApplyNetworkPlan(network NetworkConfigurator, plan NetworkPlan) (func() error, error) {
	if network == nil {
		return nil, errors.New("network configurator unavailable")
	}
	return FinishNetworkSetup(network.ConfigureNetwork(plan))
}

// NetworkCompensationFailures extracts all rollback failures from wrapped or
// joined errors; an ordinary setup error alone remains retryable.
func NetworkCompensationFailures(err error) error {
	if err == nil {
		return nil
	}
	switch e := err.(type) {
	case *NetworkRollbackError:
		return e.Unwrap()
	case interface{ Unwrap() []error }:
		var failures []error
		for _, cause := range e.Unwrap() {
			if failure := NetworkCompensationFailures(cause); failure != nil {
				failures = append(failures, failure)
			}
		}
		return errors.Join(failures...)
	case interface{ Unwrap() error }:
		return NetworkCompensationFailures(e.Unwrap())
	default:
		var failure *NetworkRollbackError
		if errors.As(err, &failure) {
			return failure.Unwrap()
		}
		return nil
	}
}

// ErrNetworkPlanReadback means native setup has not been committed. It is not
// an assertion about a tunnel's connectivity, peer authentication or security.
var ErrNetworkPlanReadback = errors.New("native network plan readback unconfirmed")

// ConfirmNetworkSetup commits an already-applied plan only after the supplied
// owner verifies the complete native state. An unsuccessful readback consumes
// the existing cleanup; it cannot grant further mutation authority.
func ConfirmNetworkSetup(cleanup func() error, setupErr error, confirm func() error) (func() error, error) {
	if setupErr != nil {
		return FinishNetworkSetup(cleanup, setupErr)
	}
	if cleanup == nil {
		return nil, NetworkSetupFailure(ErrNetworkPlanReadback, errors.New("native cleanup owner unavailable"))
	}
	cleanup = OnceNetworkCleanup(cleanup)
	if confirm == nil {
		return nil, NetworkSetupFailure(ErrNetworkPlanReadback, cleanup())
	}
	if err := confirm(); err != nil {
		return nil, NetworkSetupFailure(errors.Join(ErrNetworkPlanReadback, err), cleanup())
	}
	return cleanup, nil
}
