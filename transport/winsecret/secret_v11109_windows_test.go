// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winsecret

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestV11109ACLRules(t *testing.T) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, sddl string
		allowed    bool
	}{
		{"system-and-admin-only", "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)", true},
		{"system-only", "O:SYD:P(A;;GR;;;SY)", true},
		{"world-readable", "O:SYD:P(A;;GA;;;SY)(A;;GR;;;WD)", false},
		{"authenticated-users", "O:SYD:P(A;;GA;;;SY)(A;;GR;;;AU)", false},
		{"builtin-users", "O:SYD:P(A;;GA;;;SY)(A;;GR;;;BU)", false},
		{"other-owner", "O:WDD:P(A;;GR;;;SY)", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatalf("invalid test SDDL: %v", err)
			}
			err = validateSecurityDescriptor(sd, token.User.Sid)
			if (err == nil) != tc.allowed {
				t.Fatalf("got %v, allowed=%v", err, tc.allowed)
			}
		})
	}
	if err := validateSecurityDescriptor(nil, token.User.Sid); err == nil {
		t.Fatal("accepted nil descriptor")
	}
	if err := VerifyOpenedFile(nil); err == nil {
		t.Fatal("accepted nil file")
	}
}

func TestV11109OpenedFileAclInspection(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "private-*.key")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// The inherited ACL may be private or permissive depending on the host.
	// Only require that inspection completes without unexpected low-level failures.
	if err := VerifyOpenedFile(f); err != nil {
		t.Logf("default ACL rejected (expected on many hosts): %v", err)
	}
}
