// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package profileinput

import "reflect"

// Local profile and preference operations accept interface-based storage and
// streams. A typed nil interface is not an acquired resource or usable stream.
func MissingLocalOwner(value any) bool {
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
