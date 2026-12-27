// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestMain doubles as the PowerShell of these tests: the same line protocol,
// with a few commands of its own.
func TestMain(m *testing.M) {
	mode := os.Getenv("CHIMERA_TEST_SHELL")
	if mode == "" {
		os.Exit(m.Run())
	}
	if mode == "refuse" {
		os.Exit(3)
	}
	fmt.Println(windowsShellReady)
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		id, code, _ := strings.Cut(in.Text(), " ")
		raw, _ := base64.StdEncoding.DecodeString(code)
		state, out := "OK", ""
		switch verb, rest, _ := strings.Cut(string(raw), " "); verb {
		case "echo":
			out = rest + "\r\n"
		case "pid":
			out = fmt.Sprint(os.Getpid())
		case "throw":
			state, out = "FAILED", rest
		case "hang":
			time.Sleep(time.Hour)
		case "die":
			os.Exit(1)
		case "noise":
			id = "0"
		}
		fmt.Println(id, state, base64.StdEncoding.EncodeToString([]byte(out)))
	}
	os.Exit(0)
}

func testShell(t *testing.T, mode string) (*WindowsShell, *int) {
	t.Helper()
	single := 0
	s := &WindowsShell{
		Command: func(string) *exec.Cmd {
			c := exec.Command(os.Args[0])
			c.Env = append(os.Environ(), "CHIMERA_TEST_SHELL="+mode)
			return c
		},
		Single: func(context.Context, string) (string, error) { single++; return "single", nil },
	}
	t.Cleanup(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.running != nil {
			s.running.end()
		}
	})
	return s, &single
}

func TestWindowsShellKeepsOneProcess(t *testing.T) {
	s, single := testShell(t, "serve")
	run := s.Runner(t.Context(), 10*time.Second)
	first, err := run("pid")
	if err != nil || first == "" {
		t.Fatal(first, err)
	}
	if out, err := run("echo grüße\nsecond line"); err != nil || out != "grüße\nsecond line" {
		t.Fatalf("%q %v", out, err)
	}
	if out, err := run("quiet"); err != nil || out != "" {
		t.Fatalf("%q %v", out, err)
	}
	if out, err := run("throw route missing"); err == nil || out != "route missing" || !strings.Contains(err.Error(), "route missing") {
		t.Fatalf("%q %v", out, err)
	}
	if again, err := run("pid"); err != nil || again != first {
		t.Fatal("a failed command ended the session", again, err)
	}
	if *single != 0 {
		t.Fatal("ran a command outside the session")
	}
}

func TestWindowsShellLosesTheSessionWithAnUnknownOutcome(t *testing.T) {
	for _, bad := range []string{"hang", "die", "noise"} {
		s, single := testShell(t, "serve")
		first, _ := s.Runner(t.Context(), 10*time.Second)("pid")
		if _, err := s.Runner(t.Context(), time.Second)(bad); err == nil || !strings.Contains(err.Error(), "outcome is unknown") {
			t.Fatalf("%s: %v", bad, err)
		}
		if *single != 0 {
			t.Fatalf("%s: repeated a command that may have run", bad)
		}
		next, err := s.Runner(t.Context(), 10*time.Second)("pid")
		if err != nil || next == first {
			t.Fatalf("%s: no new session: %q %v", bad, next, err)
		}
	}
}

func TestWindowsShellFallsBackWhereSessionsAreNotAllowed(t *testing.T) {
	s, single := testShell(t, "refuse")
	run := s.Runner(t.Context(), 10*time.Second)
	for range 2 {
		if out, err := run("echo hi"); err != nil || out != "single" {
			t.Fatal(out, err)
		}
	}
	if *single != 2 {
		t.Fatal(*single)
	}
}

func TestWindowsShellCancelledBeforeItStarts(t *testing.T) {
	s, single := testShell(t, "serve")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Runner(ctx, time.Second)("echo hi"); err == nil || s.running != nil || *single != 0 {
		t.Fatal("ran a cancelled command", err)
	}
}
