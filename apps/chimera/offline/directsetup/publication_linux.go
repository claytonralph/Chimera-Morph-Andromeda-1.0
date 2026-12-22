// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Original Chimera contribution.
package directsetup

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var ErrPublicationUncertain = errors.New("profile publication or durability uncertain; inspect before retrying")

// PublishPrivateProfile reuses the original server publication transaction.
// The validator and reader belong to the caller; this layer owns only private
// local file publication, never configuration or network admission.
func PublishPrivateProfile(path, profile string, read func(string) (string, error), step func(string) error) error {
	if read == nil {
		return errors.New("profile reader unavailable")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "." || filepath.Base(path) == "/" {
		return errors.New("absolute clean profile path required")
	}
	dir, slot := filepath.Dir(path), filepath.Base(path)
	initial, err := os.Lstat(dir)
	if err != nil || !privateProfileDirectory(initial) {
		return errors.New("private owned profile directory required")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("profile directory unavailable")
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return errors.New("profile directory unavailable")
	}
	defer d.Close()
	sameDirectory := func() bool {
		current, err := d.Stat()
		if err != nil || !privateProfileDirectory(current) || !os.SameFile(initial, current) {
			return false
		}
		named, err := os.Lstat(dir)
		return err == nil && privateProfileDirectory(named) && os.SameFile(current, named)
	}
	if !sameDirectory() {
		return errors.New("profile directory identity unavailable")
	}
	if _, err := root.Lstat(slot); !errors.Is(err, os.ErrNotExist) {
		return errors.New("profile publication refused; destination may exist")
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return errors.New("profile staging unavailable")
	}
	stage := ".chimera-profile-" + hex.EncodeToString(token[:])
	f, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("profile staging unavailable")
	}
	defer f.Close()
	stageExists := true
	defer func() {
		if stageExists {
			_ = root.Remove(stage)
		}
	}()
	if err := f.Chmod(0600); err != nil {
		return errors.New("profile staging permissions unavailable")
	}
	n, writeErr := f.WriteString(profile)
	if n != len(profile) && writeErr == nil {
		writeErr = io.ErrShortWrite
	}
	syncErr := f.Sync()
	staged, statErr := f.Stat()
	closeErr := f.Close()
	if errors.Join(writeErr, syncErr, statErr, closeErr) != nil || !privateProfileFile(staged) {
		return errors.New("profile staging failed")
	}
	// Use the actual startup reader, then confirm that the named and pinned
	// staging records still identify the same private regular file.
	got, err := read(filepath.Join(dir, stage))
	actual, statErr := root.Lstat(stage)
	if err != nil || statErr != nil || got != profile || !privateProfileFile(actual) ||
		!os.SameFile(staged, actual) || !sameDirectory() {
		return errors.New("staged profile readback rejected")
	}
	if step != nil {
		if err := step("before-publication"); err != nil {
			return errors.New("profile publication refused")
		}
	}
	if !sameDirectory() {
		return errors.New("profile directory identity changed")
	}
	// Link through the pinned directory. The operation cannot replace a
	// pre-existing destination. Never delete the destination on failure.
	if err := root.Link(stage, slot); err != nil {
		return errors.New("profile publication refused; destination may exist")
	}
	if err := root.Remove(stage); err != nil {
		return ErrPublicationUncertain
	}
	stageExists = false
	if step != nil {
		if err := step("after-publication"); err != nil {
			return ErrPublicationUncertain
		}
	}
	if err := d.Sync(); err != nil || !sameDirectory() {
		return ErrPublicationUncertain
	}
	published, err := root.Lstat(slot)
	if err != nil || !privateProfileFile(published) || !os.SameFile(staged, published) {
		return ErrPublicationUncertain
	}
	final, err := read(path)
	if err != nil || final != profile || !sameDirectory() {
		return ErrPublicationUncertain
	}
	last, err := root.Lstat(slot)
	if err != nil || !privateProfileFile(last) || !os.SameFile(published, last) {
		return ErrPublicationUncertain
	}
	return nil
}

func privateProfileDirectory(info os.FileInfo) bool {
	if info == nil || !info.IsDir() || info.Mode().Perm() != 0700 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat != nil && stat.Uid == uint32(os.Geteuid())
}

func privateProfileFile(info os.FileInfo) bool {
	if info == nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat != nil && stat.Uid == uint32(os.Geteuid()) && stat.Nlink == 1
}
