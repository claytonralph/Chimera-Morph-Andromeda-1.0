// SPDX-License-Identifier: Apache-2.0

// Extracted generic transaction presence value.
package transactionpolicy

// StagedValue distinguishes an explicitly configured zero or nil from an
// absent directive. Staged snapshots are copied by value before publication.
type StagedValue[T any] struct {
	Present bool
	Value   T
}
