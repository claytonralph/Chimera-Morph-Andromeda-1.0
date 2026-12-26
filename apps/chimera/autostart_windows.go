// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const autostartTask = "Chimera VPN"

func taskScheduler(args ...string) error {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(dir, "schtasks.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("task scheduler: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func autostartOn() bool { return taskScheduler("/Query", "/TN", autostartTask) == nil }

// setAutostart uses a scheduled task: unlike the Startup folder it can start
// Chimera with administrator rights without asking at every logon.
func setAutostart(on bool) error {
	if !on {
		if !autostartOn() {
			return nil
		}
		return taskScheduler("/Delete", "/F", "/TN", autostartTask)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// An administrator task must not run a file that anyone can replace.
	if programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err != nil || !strings.HasPrefix(strings.ToLower(exe), strings.ToLower(programs)+`\`) {
		return errors.New("install Chimera first; only the installed app can start with Windows")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "chimera-task-*.xml")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	_, err = f.Write(utf16File(autostartXML(exe, user.User.Sid.String())))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return taskScheduler("/Create", "/F", "/TN", autostartTask, "/XML", name)
}

func autostartXML(exe, sid string) string {
	esc := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Starts the Chimera VPN app at logon.</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>` + esc(sid) + `</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>` + esc(sid) + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>` + esc(exe) + `</Command><Arguments>--background</Arguments></Exec></Actions>
</Task>
`
}

func utf16File(s string) []byte {
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// leaveConsole closes the console window of a background start.
func leaveConsole() {
	_, _, _ = windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole").Call()
}

// writeAdminFile creates a file for administrators and the system only: a
// program without administrator rights must not reach the running app.
func writeAdminFile(path string, data []byte) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}
