// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"chimera.dev/chimeraapp/internal/serversetup"
)

// serverSetupJob is the one setup that may run at a time. The page starts it,
// asks how it goes, and takes the new profile exactly once.
type serverSetupJob struct {
	mu     sync.Mutex
	run    func(context.Context, serversetup.Request, serversetup.Options) (serversetup.Result, error)
	cancel context.CancelFunc
	state  serverSetupState
}

type serverSetupState struct {
	Running     bool                `json:"running"`
	Steps       []string            `json:"steps"`
	Error       string              `json:"error,omitempty"`
	Fingerprint string              `json:"fingerprint,omitempty"` // to be confirmed by the user
	Result      *serversetup.Result `json:"result,omitempty"`
}

const (
	serverSetupTimeout  = 15 * time.Minute
	serverSetupMaxBytes = 64 << 10
)

func setupOptions(say func(string)) serversetup.Options {
	dir := ""
	if exe, err := os.Executable(); err == nil {
		dir = filepath.Dir(exe)
	}
	return serversetup.Options{Version: version, PackageDir: dir, Say: say}
}

// serverSetup: POST starts, GET reports, DELETE cancels.
func (a *appServer) serverSetup(w http.ResponseWriter, r *http.Request) {
	j := &a.setupJob
	switch r.Method {
	case http.MethodGet:
		j.mu.Lock()
		defer j.mu.Unlock()
		writeJSON(w, j.state)
		j.state.Result = nil // the profile leaves the memory with the first answer
	case http.MethodDelete:
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.cancel != nil {
			j.cancel()
		}
		writeJSON(w, struct{}{})
	case http.MethodPost:
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, serverSetupMaxBytes))
		defer wipe(raw)
		var req serversetup.Request
		if err != nil || json.Unmarshal(raw, &req) != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if err := req.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if a.manager != nil && a.manager.Status().Active {
			http.Error(w, "press OFF first: the server is set up over your normal internet", http.StatusConflict)
			return
		}
		if !j.start(req) {
			http.Error(w, "a setup is already running", http.StatusConflict)
			return
		}
		writeJSON(w, struct{}{})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (j *serverSetupJob) start(req serversetup.Request) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.state.Running {
		return false
	}
	run := j.run
	if run == nil {
		run = serversetup.Run
	}
	ctx, cancel := context.WithTimeout(context.Background(), serverSetupTimeout)
	j.cancel = cancel
	j.state = serverSetupState{Running: true, Steps: []string{}}
	go func() {
		defer cancel()
		result, err := run(ctx, req, setupOptions(func(step string) {
			j.mu.Lock()
			j.state.Steps = append(j.state.Steps, step)
			j.mu.Unlock()
		}))
		j.mu.Lock()
		defer j.mu.Unlock()
		j.state.Running = false
		var unknown *serversetup.UnknownHostError
		switch {
		case errors.As(err, &unknown):
			j.state.Fingerprint = unknown.Fingerprint
		case errors.Is(ctx.Err(), context.Canceled):
			j.state.Error = "cancelled"
		case ctx.Err() != nil:
			j.state.Error = "the server took too long"
		case err != nil:
			j.state.Error = err.Error()
		default:
			j.state.Result = &result
		}
	}()
	return true
}

// runServerSetup is the same from the command line:
//
//	chimera setup-server --host IP --device NAME --output FILE [--key FILE]
//
// The password comes from CHIMERA_SSH_PASSWORD, never from the arguments,
// which other users of this computer could see.
func runServerSetup(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("setup-server", flag.ContinueOnError)
	req := serversetup.Request{Password: os.Getenv("CHIMERA_SSH_PASSWORD")}
	flags.StringVar(&req.Host, "host", "", "server address")
	flags.IntVar(&req.Port, "port", 22, "SSH port")
	flags.StringVar(&req.User, "user", "root", "user on the server")
	flags.StringVar(&req.Device, "device", "computer", "name of this device")
	flags.StringVar(&req.Fingerprint, "fingerprint", "", "the server's key as you confirmed it (SHA256:…)")
	key := flags.String("key", "", "private key file")
	output := flags.String("output", "", "file for the new profile")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *output == "" {
		return errors.New("usage: chimera setup-server --host IP --device NAME --output FILE [--user U] [--port N] [--key FILE] [--fingerprint SHA256:…]")
	}
	if *key != "" {
		raw, err := os.ReadFile(*key)
		if err != nil {
			return err
		}
		req.Key = string(raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), serverSetupTimeout)
	defer cancel()
	result, err := serversetup.Run(ctx, req, setupOptions(func(step string) { fmt.Fprintln(out, step) }))
	var unknown *serversetup.UnknownHostError
	if errors.As(err, &unknown) {
		return fmt.Errorf("this server's key is %s\nIf that is right, run the command again with --fingerprint %s", unknown.Fingerprint, unknown.Fingerprint)
	}
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(result.Profile + "\n")
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Fprintf(out, "Done. Import %s in the app.\n", *output)
	return nil
}
