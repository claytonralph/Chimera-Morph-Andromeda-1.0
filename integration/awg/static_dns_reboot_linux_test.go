// SPDX-License-Identifier: Apache-2.0

//go:build linux

package awgadapter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A reboot wipes /run but keeps /etc/resolv.conf. The backup must be in the
// persistent location so recovery after the reboot restores the original.
func TestStaticDNSBackupSurvivesSimulatedReboot(t *testing.T) {
	conf := redirectResolv(t)
	original := "nameserver 192.168.1.1\n"
	if err := os.WriteFile(conf, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := applyStaticDNS([]string{"10.8.0.1"}); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(resolvBackupPath, filepath.Dir(legacyResolvBackupPath)) {
		t.Fatal("backup must not be stored in the volatile legacy directory")
	}
	// Simulated reboot: the volatile directory disappears.
	if err := os.RemoveAll(filepath.Dir(legacyResolvBackupPath)); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreStaticDNS()
	if err != nil || !restored {
		t.Fatalf("restored=%v err=%v", restored, err)
	}
	if got := readFile(t, conf); got != original {
		t.Fatalf("original not restored after reboot: %q", got)
	}
}

func TestStaticDNSAdoptsLegacyBackup(t *testing.T) {
	conf := redirectResolv(t)
	original := "nameserver 192.168.1.1\n"
	if err := os.MkdirAll(filepath.Dir(legacyResolvBackupPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyResolvBackupPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte(chimeraResolvHeader+"nameserver 10.8.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreStaticDNS()
	if err != nil || !restored {
		t.Fatalf("restored=%v err=%v", restored, err)
	}
	if got := readFile(t, conf); got != original {
		t.Fatalf("legacy backup not restored: %q", got)
	}
	for _, p := range []string{legacyResolvBackupPath, resolvBackupPath} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s must be removed after restore", p)
		}
	}
}

func TestStaticDNSAdoptsLegacyAbsenceMarker(t *testing.T) {
	conf := redirectResolv(t)
	if err := os.MkdirAll(filepath.Dir(legacyResolvBackupPath), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{legacyResolvBackupPath, legacyResolvAbsentPath} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(conf, []byte(chimeraResolvHeader+"nameserver 10.8.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if restored, err := restoreStaticDNS(); err != nil || !restored {
		t.Fatalf("restored=%v err=%v", restored, err)
	}
	if _, err := os.Lstat(conf); !os.IsNotExist(err) {
		t.Fatal("resolv.conf that did not exist before must be removed")
	}
}

func TestStaticDNSRefusesConflictingLegacyAndPersistentBackups(t *testing.T) {
	conf := redirectResolv(t)
	for _, p := range []string{legacyResolvBackupPath, resolvBackupPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("nameserver 192.168.1.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	vpn := chimeraResolvHeader + "nameserver 10.8.0.1\n"
	if err := os.WriteFile(conf, []byte(vpn), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := restoreStaticDNS(); err == nil {
		t.Fatal("two competing backups must be reported, not guessed")
	}
	if got := readFile(t, conf); got != vpn {
		t.Fatalf("resolv.conf changed despite ambiguous evidence: %q", got)
	}
}

func TestStaticDNSBackupIsPrivate(t *testing.T) {
	conf := redirectResolv(t)
	if err := os.WriteFile(conf, []byte("nameserver 192.168.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := applyStaticDNS([]string{"10.8.0.1"}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(resolvBackupPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v, want 0600", st.Mode().Perm())
	}
	if _, err := restoreStaticDNS(); err != nil {
		t.Fatal(err)
	}
}
