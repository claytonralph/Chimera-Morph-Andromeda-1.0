// SPDX-License-Identifier: Apache-2.0

package uapiwire

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestSetPlanOrderingSectionsAndLineIndexes(t *testing.T) {
	lines := []string{"listen_port=12", "public_key=abc", "allowed_ip=10.0.0.0/8", "allowed_ip=-10.0.0.0/8", ""}
	plan, err := ParseSetPlan(lines)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Directives) != 4 {
		t.Fatalf("directives: %d", len(plan.Directives))
	}
	for i, want := range []string{"listen_port", "public_key", "allowed_ip", "allowed_ip"} {
		got := plan.Directives[i]
		if got.LineIndex != i || got.Key != want || got.PeerSection != (i > 0) {
			t.Fatalf("wrong directive %d: %+v", i, got)
		}
	}
}

func TestSetPlanRefusesMissingTerminatorOrMalformedLines(t *testing.T) {
	for _, lines := range [][]string{nil, {"key=value"}, {"", "key=value", ""}, {"=x", ""}, {"noequals", ""}} {
		if _, err := ParseSetPlan(lines); err == nil {
			t.Errorf("accepted malformed %#v", lines)
		}
	}
}

func TestPersistentReadDoesNotConsumeSecondRequest(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("foo=bar\n\nget=1\n\n"))
	got, err := ReadSetLines(r)
	if err != nil || len(got) != 2 || got[0] != "foo=bar" {
		t.Fatalf("got=%v err=%v", got, err)
	}
	got, err = ReadSetLines(r)
	if err != nil || len(got) != 2 || got[0] != "get=1" {
		t.Fatalf("second got=%v err=%v", got, err)
	}
}

func TestSetReadLimitsAndIncompleteRequest(t *testing.T) {
	if _, err := ReadSetLines(strings.NewReader("foo=bar\n")); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncation err=%v", err)
	}
	if _, err := ReadSetLines(strings.NewReader("a=" + strings.Repeat("b", 65536) + "\n\n")); err == nil {
		t.Fatal("oversized line accepted")
	}
}

func TestNormalizeInProcessSet(t *testing.T) {
	got, err := NormalizeInProcessSet("listen_port=4\n")
	if err != nil || got != "listen_port=4\n\n" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if _, err := NormalizeInProcessSet("listen_port=4\n\nlisten_port=5\n"); err == nil {
		t.Fatal("accepted trailing second request")
	}
}
