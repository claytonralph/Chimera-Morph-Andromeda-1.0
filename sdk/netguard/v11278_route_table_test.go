// SPDX-License-Identifier: Apache-2.0

package netguard

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// These tests use fake command output, not a privileged host routing table.
type v11278RouteRunner struct {
	output string
	err    error
	calls  []string
}

func (f *v11278RouteRunner) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	return []byte(f.output), f.err
}
func TestV11278RouteTableAbsenceRequiresUnambiguousDiagnostic(t *testing.T) {
	tests := []struct {
		name, output string
		err          error
		absent       bool
	}{
		{"ipv4_known_absent", "Error: ipv4: FIB table does not exist.\n", errors.New("exit status 2"), true},
		{"native_dump_terminated", "Error: ipv4: FIB table does not exist.\nDump terminated\n", errors.New("exit status 2"), true},
		{"native_dump_extra_error", "Error: ipv4: FIB table does not exist.\nDump terminated\nPermission denied\n", errors.New("exit status 2"), false},
		{"ipv6_known_absent", "Error: ipv6: FIB table does not exist.\n", errors.New("exit status 2"), true},
		{"ambiguous_permission_error", "Error: ipv4: FIB table does not exist.\nError: Permission denied\n", errors.New("exit status 2"), false},
		{"ambiguous_command_failure", "Permission denied", errors.New("FIB table does not exist"), false},
		{"unexpected_text", "Error: FIB table does not exist; dump aborted", errors.New("exit status 2"), false},
		{"routing_policy_failure", "Error: Operation not permitted", errors.New("exit status 1"), false},
		{"available_empty", "", nil, true},
		{"existing_route", "default dev tun0\n", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runner := &v11278RouteRunner{output: tc.output, err: tc.err}
			got, err := (Operations{R: runner}).routeTableContents("-4")
			if tc.err != nil && (err == nil) == (!tc.absent) {
				t.Fatalf("unexpected error interpretation: err=%v output=%q", err, got)
			}
			if tc.err == nil && err != nil {
				t.Fatal(err)
			}
			if len(runner.calls) != 1 || runner.calls[0] != "ip -4 route show table 11806" {
				t.Fatalf("unexpected command: %v", runner.calls)
			}
		})
	}
}

func TestV11278RejectAmbiguousRoutingFailureBeforeRuleMutation(t *testing.T) {
	// Ensure the conservative table check fails before the caller creates rules.
	runner := &v11278RouteRunner{output: "Error: ipv4: FIB table does not exist.\nPermission denied", err: errors.New("exit status 2")}
	if err := (Operations{R: runner}).checkRules("-4"); err == nil {
		t.Fatal("ambiguous routing error admitted")
	}
	for _, call := range runner.calls {
		if strings.Contains(call, " add ") {
			t.Fatalf("unexpected mutation %q", call)
		}
	}
}
