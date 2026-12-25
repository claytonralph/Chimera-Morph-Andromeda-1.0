// SPDX-License-Identifier: Apache-2.0

package pq

import "testing"

// Run is started in its own goroutine. A status read before it is scheduled
// must not look like a client without key renewal.
func TestClientStatusBeforeRunIsStarting(t *testing.T) {
	if got := new(Client).Status().State; got != "starting" {
		t.Fatalf("state before Run = %q, want starting", got)
	}
}
