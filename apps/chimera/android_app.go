// SPDX-License-Identifier: Apache-2.0

//go:build android

package main

/*
#include <jni.h>
#include <stdlib.h>
void chimera_init(JNIEnv *env, jclass cls);
char *chimera_text(JNIEnv *env, jstring s);
jstring chimera_string(JNIEnv *env, const char *s);
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"chimera.dev/awgadapter"
)

// The Android app is a thin shell around the same program: it shows the same
// page in a window of its own, and Android's VPN service gives the tunnel.

var phone struct {
	sync.Mutex
	app  *appServer
	quit chan os.Signal
	// asked: Android wants the VPN on, and it is being tried.
	asked atomic.Bool
	// again: the VPN service may have been started; it needs to hear the state
	// even if that has not changed.
	again atomic.Bool
}

func text(env *C.JNIEnv, s C.jstring) string {
	c := C.chimera_text(env, s)
	defer C.free(unsafe.Pointer(c))
	return C.GoString(c)
}

// Core.start(files, cache): called once, before anything else.
//
//export Java_dev_chimera_app_Core_start
func Java_dev_chimera_app_Core_start(env *C.JNIEnv, cls C.jclass, files, cache C.jstring) {
	C.chimera_init(env, cls)
	home, tmp := text(env, files), text(env, cache)
	_ = os.Setenv("HOME", home)
	_ = os.Setenv("XDG_CONFIG_HOME", home)
	_ = os.Setenv("TMPDIR", tmp)
	awgadapter.SetAndroidHost(awgadapter.AndroidHost{Establish: establishOnAndroid, Up: tunnelUpOnAndroid, Gone: func() { _, _ = askJava("gone", "") }, Protect: protectOnAndroid, StateDir: home + "/state"})
	phone.quit = make(chan os.Signal, 1)
	go func() {
		err := runApp(phone.quit, hostOptions{started: func(a *appServer) {
			phone.Lock()
			phone.app = a
			phone.Unlock()
			go tellPhone(a)
		}}, func(address string, _ *LogStore) { _, _ = askJava("ready", address) })
		why := ""
		if err != nil {
			why = err.Error()
		}
		_, _ = askJava("ended", why)
	}()
}

// Core.toGo(what, arg) tells the core something, and never waits for the VPN.
//
//export Java_dev_chimera_app_Core_toGo
func Java_dev_chimera_app_Core_toGo(env *C.JNIEnv, _ C.jclass, what, arg C.jstring) {
	w, a := text(env, what), text(env, arg)
	if w == "network" {
		var n awgadapter.AndroidNetwork
		if json.Unmarshal([]byte(a), &n) == nil {
			awgadapter.SetAndroidNetwork(n)
		}
		return
	}
	go func() {
		app := phoneApp(20 * time.Second)
		if app == nil {
			return
		}
		switch w {
		case "connect":
			phone.asked.Store(true)
			problem := app.connectSelected(context.Background(), 40)
			phone.asked.Store(false)
			phone.again.Store(true)
			if problem != "" {
				_, _ = askJava("problem", problem)
			}
		case "disconnect":
			app.logs.Add("INFO", "The phone turned the VPN off: "+a)
			app.stopConnection()
			phone.again.Store(true)
		case "quit":
			phone.quit <- syscall.SIGTERM
		}
	}()
}

func phoneApp(wait time.Duration) *appServer {
	for end := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
		phone.Lock()
		a := phone.app
		phone.Unlock()
		if a != nil || time.Now().After(end) {
			return a
		}
	}
}

// tellPhone keeps the notification right.
func tellPhone(a *appServer) {
	last := "off"
	for ; ; time.Sleep(time.Second) {
		s := a.manager.Status()
		state := "off"
		switch {
		case s.Connected:
			state = "on"
		case s.Active, phone.asked.Load():
			state = "connecting"
		default:
			if a.lifecycleMu.TryLock() {
				if a.blockHeld || a.blockedByEarlier {
					state = "blocked"
				}
				a.lifecycleMu.Unlock()
			} else {
				continue // something is going on; look again
			}
		}
		if again := phone.again.Swap(false); again || state != last {
			if _, err := askJava("state", state); err == nil {
				last = state
			} else {
				phone.again.Store(true)
			}
		}
	}
}

func establishOnAndroid(t awgadapter.AndroidTunnel) (int, error) {
	raw, err := json.Marshal(t)
	if err != nil {
		return -1, err
	}
	answer, err := askJava("establish", string(raw))
	phone.again.Store(true)
	if err != nil {
		return -1, err
	}
	number, ok := strings.CutPrefix(answer, "fd ")
	fd, err := strconv.Atoi(number)
	if !ok || err != nil || fd < 0 {
		return -1, errors.New(answer)
	}
	return fd, nil
}

func tunnelUpOnAndroid(name string) error {
	answer, err := askJava("up", name)
	if err == nil && answer != "ok" {
		err = errors.New("Android did not switch the VPN on in time. Please try again.")
	}
	return err
}

func protectOnAndroid(fd int) error {
	answer, err := askJava("protect", strconv.Itoa(fd))
	if err == nil && answer != "ok" {
		err = errors.New("Android did not let a connection to the server leave outside the VPN")
	}
	return err
}

// connectSelected turns the VPN on with the server that was used last, because
// the phone asked for it: Chimera is its always-on VPN.
func (a *appServer) connectSelected(ctx context.Context, tries int) string {
	saved, ok, err := readServerStore(a.serverStorePath())
	if err != nil || !ok || saved.Selected < 0 {
		return "Add a server in Chimera first."
	}
	ctx, done := a.auto.begin(ctx)
	defer done()
	for try := 1; ; try++ {
		if a.manager.Status().Active {
			return ""
		}
		result := a.startConnection(ctx, connectionRequest{Config: saved.Profiles[saved.Selected].Config, Interface: a.defaultIface})
		if result.code == 0 {
			a.logs.Add("INFO", "Connected because the phone asked for it")
			return ""
		}
		if ctx.Err() != nil {
			return "" // OFF
		}
		if try >= tries {
			return "Chimera could not connect. Open the app to see why."
		}
		select {
		case <-ctx.Done():
		case <-time.After(startRetry):
		}
	}
}
