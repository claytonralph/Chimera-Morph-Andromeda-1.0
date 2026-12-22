// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package diagnosticexport

import (
	"errors"
	"os"
)

const publishedReadFlags = os.O_RDONLY

func validSlot(string) bool { return true }

func publish(root *os.Root, dir *os.File, stage, slot string) error {
	if err := root.Link(stage, slot); err != nil {
		return errors.New("diagnostic publication refused")
	}
	if err := root.Remove(stage); err != nil {
		return errors.New("diagnostic published; staging cleanup uncertain")
	}
	if err := dir.Sync(); err != nil {
		return errors.New("diagnostic publication durability uncertain")
	}
	return nil
}

// The staged file was flushed before linking and the directory after linking.
func syncPublished(*os.File) error { return nil }
