// SPDX-License-Identifier: Apache-2.0

//go:build windows

// Package winsecret checks ACLs on the already-open file handle, not a path.
// A private key must only grant access to the current identity, LocalSystem,
// and the built-in Administrators group. Unsupported allow-ACE forms fail closed.
package winsecret

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// VerifyOpenedFile rejects unsafe or uninspectable file ACLs. This is not a
// substitute for protecting the parent directories or a host-level kill switch.
func VerifyOpenedFile(f *os.File) error {
	if f == nil {
		return errors.New("nil private-key file")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("private-key ACL inspection: %w", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("private-key token user: %w", err)
	}
	return validateSecurityDescriptor(sd, user.User.Sid)
}

func validateSecurityDescriptor(sd *windows.SECURITY_DESCRIPTOR, user *windows.SID) error {
	if sd == nil || user == nil || !user.IsValid() {
		return errors.New("private-key missing security descriptor or identity")
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	allowed := func(sid *windows.SID) bool {
		return sid != nil && sid.IsValid() && (sid.Equals(user) || sid.Equals(system) || sid.Equals(admins))
	}
	owner, _, err := sd.Owner()
	if err != nil || !allowed(owner) {
		return errors.New("private-key owner must be current user, SYSTEM, or Administrators")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New("private-key missing or null DACL")
	}
	if acl.AceCount > 256 {
		return errors.New("private-key excessive ACL entries")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("private-key ACL entry %d: %w", i, err)
		}
		if ace == nil || ace.Header.AceSize < 16 {
			return errors.New("private-key malformed ACL entry")
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue // Deny ACEs cannot grant access.
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			// SID header is 8 bytes, followed by four bytes per subauthority.
			// Verify the ACE bounds before asking Windows to inspect this SID.
			subAuthorities := *(*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(sid)) + 1))
			if subAuthorities > 15 || int(ace.Header.AceSize) < 8+8+4*int(subAuthorities) {
				return errors.New("private-key malformed ACL SID")
			}
			if !allowed(sid) {
				return errors.New("private-key ACL grants access to untrusted identity")
			}
		default:
			// Object/callback/conditional ACE semantics are not evaluated.
			return errors.New("private-key ACL contains unsupported ACE type")
		}
	}
	return nil
}
