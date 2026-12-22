// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package sessionlifecycle

import (
	"context"
	"reflect"
)

// MissingOwner also detects interface values containing nil pointers. It grants
// no resource authority and must be checked before invoking owner methods.
func MissingOwner(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

type RuntimePreparer interface {
	Prepare(context.Context) error
	Done() <-chan struct{}
}
