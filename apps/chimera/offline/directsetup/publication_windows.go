// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package directsetup

import (
	"chimera.dev/platform/configstorefs"
	"errors"
)

var ErrPublicationUncertain = errors.New("profile publication or durability uncertain; inspect before retrying")

// The caller validates the generated profile before publication. The Windows
// storage owner checks the exact staged bytes, ACL and no-replace move; the
// caller's real reader checks the published record before reporting success.
func PublishPrivateProfile(path, profile string, read func(string) (string, error), step func(string) error) error {
	if read == nil {
		return errors.New("profile reader unavailable")
	}
	if step != nil {
		if err := step("before-publication"); err != nil {
			return errors.New("profile publication refused")
		}
	}
	data := []byte(profile)
	defer clear(data)
	if err := configstorefs.CreateEnrolmentFile(path, data); err != nil {
		if errors.Is(err, configstorefs.ErrEnrolmentUncertain) {
			return ErrPublicationUncertain
		}
		return errors.New("private profile publication refused")
	}
	if step != nil {
		if err := step("after-publication"); err != nil {
			return ErrPublicationUncertain
		}
	}
	got, err := read(path)
	if err != nil || got != profile {
		return ErrPublicationUncertain
	}
	return nil
}
