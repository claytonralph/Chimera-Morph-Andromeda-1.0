// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WindowsShell runs native commands in one PowerShell that stays open for a
// moment, instead of starting one for each. Starting PowerShell and loading its
// networking module takes about a second, and turning the VPN on needs some
// thirty commands.
//
// Every command runs in a scope of its own and with the same error handling as
// a separate PowerShell. Commands travel over the process's own pipes. When
// Chimera ends, however it ends, the pipe closes and PowerShell ends with it.
type WindowsShell struct {
	// Command prepares PowerShell with the given command line; Single runs one
	// command the old way, for systems that do not allow the session.
	Command func(script string) *exec.Cmd
	Single  func(ctx context.Context, script string) (string, error)

	mu      sync.Mutex
	running *windowsShellProcess
	refused bool
	next    uint64
	idle    *time.Timer
}

type windowsShellProcess struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	answers chan string
	exited  chan struct{}
}

const (
	windowsShellIdle  = 30 * time.Second
	windowsShellReady = "CHIMERA-READY"
	windowsShellMax   = 4 << 20
)

// windowsShellLoop reads one command a line and answers with one line: its
// number, whether it succeeded, and what it printed. A system that restricts
// PowerShell's language cannot run it and says so by not getting ready.
const windowsShellLoop = `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { exit 3 };
[Console]::Out.WriteLine('` + windowsShellReady + `'); [Console]::Out.Flush();
while ($null -ne ($chimeraLine = [Console]::In.ReadLine())) {
    $chimeraPart = $chimeraLine.Split(' ');
    try {
        $chimeraText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($chimeraPart[1]));
        $chimeraOut = (& ([ScriptBlock]::Create($chimeraText)) *>&1 | Out-String -Width 4096);
        $chimeraState = 'OK'
    } catch { $chimeraOut = ($_ | Out-String -Width 4096); $chimeraState = 'FAILED' };
    [Console]::Out.WriteLine($chimeraPart[0] + ' ' + $chimeraState + ' ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$chimeraOut)));
    [Console]::Out.Flush()
}`

var errWindowsShellRefused = errors.New("PowerShell session unavailable")

// Runner runs commands in the session, each with its own time limit. A command
// that is cancelled or too slow ends the whole session: its outcome is unknown,
// exactly as when a separate PowerShell was ended.
func (s *WindowsShell) Runner(parent context.Context, timeout time.Duration) WindowsRunner {
	return func(script string) (string, error) {
		ctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !s.refused {
			err := s.start(ctx)
			if err == nil {
				return s.ask(ctx, script)
			}
			if !errors.Is(err, errWindowsShellRefused) {
				return "", err
			}
			s.refused = true // nothing has run yet, so the old way is safe
		}
		return s.Single(ctx, script)
	}
}

// start opens the session unless it is open. Called with the lock held.
func (s *WindowsShell) start(ctx context.Context) error {
	if s.idle != nil {
		s.idle.Stop()
	}
	if p := s.running; p != nil {
		select {
		case <-p.exited:
			s.running = nil
		default:
			return nil
		}
	}
	cmd := s.Command(windowsShellLoop)
	in, err := cmd.StdinPipe()
	if err != nil {
		return errWindowsShellRefused
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return errWindowsShellRefused
	}
	if err := cmd.Start(); err != nil {
		return errWindowsShellRefused
	}
	p := &windowsShellProcess{cmd: cmd, in: in, answers: make(chan string), exited: make(chan struct{})}
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		lines := bufio.NewScanner(out)
		lines.Buffer(make([]byte, 0, 64<<10), windowsShellMax)
		for lines.Scan() {
			select {
			case p.answers <- strings.TrimSpace(lines.Text()):
			case <-p.exited:
				return
			}
		}
	}()
	go func() {
		<-gone
		_ = cmd.Process.Kill() // it closed its output: nothing more will come
		_ = cmd.Wait()
		close(p.exited)
	}()
	select {
	case line := <-p.answers:
		if line == windowsShellReady {
			s.running = p
			return nil
		}
	case <-p.exited:
	case <-ctx.Done():
		p.end()
		return fmt.Errorf("start PowerShell: %w", ctx.Err())
	}
	p.end()
	return errWindowsShellRefused
}

func (p *windowsShellProcess) end() {
	_ = p.in.Close()
	_ = p.cmd.Process.Kill()
	for {
		select {
		case <-p.answers: // the reader may be waiting to hand over a line
		case <-p.exited:
			return
		}
	}
}

func (s *WindowsShell) ask(ctx context.Context, script string) (string, error) {
	p := s.running
	s.next++
	id := strconv.FormatUint(s.next, 10)
	lost := func(cause error) (string, error) {
		s.running = nil
		p.end()
		return "", fmt.Errorf("PowerShell: %w; the command's outcome is unknown", cause)
	}
	sent := make(chan error, 1)
	go func() {
		_, err := io.WriteString(p.in, id+" "+base64.StdEncoding.EncodeToString([]byte(script))+"\n")
		sent <- err
	}()
	select {
	case err := <-sent:
		if err != nil {
			return lost(err)
		}
	case <-ctx.Done():
		return lost(ctx.Err())
	}
	select {
	case line := <-p.answers:
		part := strings.Split(line, " ")
		if len(part) == 2 {
			part = append(part, "") // printed nothing
		}
		if len(part) != 3 || part[0] != id || part[1] != "OK" && part[1] != "FAILED" {
			return lost(errors.New("unexpected answer"))
		}
		raw, err := base64.StdEncoding.DecodeString(part[2])
		if err != nil {
			return lost(errors.New("unreadable answer"))
		}
		s.closeWhenIdle()
		text := strings.TrimSpace(string(raw))
		if part[1] == "FAILED" {
			return text, fmt.Errorf("PowerShell: %s", text)
		}
		return text, nil
	case <-p.exited:
		return lost(errors.New("ended unexpectedly"))
	case <-ctx.Done():
		return lost(ctx.Err())
	}
}

func (s *WindowsShell) closeWhenIdle() {
	if s.idle != nil {
		s.idle.Stop()
	}
	p := s.running
	s.idle = time.AfterFunc(windowsShellIdle, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.running == p && p != nil {
			s.running = nil
			p.end()
		}
	})
}

// Warm opens the session ahead of the first command and loads what the
// commands need, so that this happens while other things are prepared.
func (s *WindowsShell) Warm() {
	go func() {
		_, _ = s.Runner(context.Background(), time.Minute)("Import-Module NetTCPIP, DnsClient -ErrorAction Stop")
	}()
}
