// SPDX-License-Identifier: Apache-2.0

// Package serversetup installs a Chimera server on a Linux machine over SSH,
// or enrols another device on one that has it, and returns the device profile.
//
// It runs the same server package and setup script as the manual way. The
// password or key is used for this one connection and is never stored or
// logged, and neither is the profile.
package serversetup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Request is one setup. Fingerprint is the server's host key as the user
// confirmed it; without it, Run only finds out what it is.
type Request struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	Password    string `json:"password"`
	Key         string `json:"key"`
	Device      string `json:"device"`
	Fingerprint string `json:"fingerprint"`
	// Action: empty sets up the server or this device on it; see the others.
	Action string `json:"action"`
}

const (
	ActionDevices = "devices" // list them
	ActionRemove  = "remove"  // lock Device out, and list the others
)

// Options are the app's side of it.
type Options struct {
	Version string
	// PackageDir may hold the server package; otherwise the server downloads
	// it from the release page itself.
	PackageDir string
	// Say reports progress in plain words.
	Say func(string)
}

// Result is the new device's profile.
type Result struct {
	Name    string `json:"name"`
	Profile string `json:"profile,omitempty"`
	// Devices of the server, when asked for them.
	Devices []Device `json:"devices,omitempty"`
}

// Device is one that may connect. Own is set by the app.
type Device struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Own     bool   `json:"own,omitempty"`
}

// UnknownHostError carries the host key of a server nobody confirmed yet.
type UnknownHostError struct{ Fingerprint string }

func (e *UnknownHostError) Error() string { return "server key not confirmed: " + e.Fingerprint }

const releases = "https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v"

var (
	deviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	userName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
	hostName   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	versionNum = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
)

// Validate checks everything that ends up in a command or an address.
func (r *Request) Validate() error {
	r.Host, r.User, r.Device = strings.TrimSpace(r.Host), strings.TrimSpace(r.User), strings.TrimSpace(r.Device)
	if r.Port == 0 {
		r.Port = 22
	}
	if r.User == "" {
		r.User = "root"
	}
	switch {
	case net.ParseIP(r.Host) == nil && !hostName.MatchString(r.Host):
		return errors.New("enter the server's IP address")
	case r.Port < 1 || r.Port > 65535:
		return errors.New("the SSH port must be between 1 and 65535")
	case !userName.MatchString(r.User):
		return errors.New("the user name contains unexpected characters")
	case r.Action != "" && r.Action != ActionDevices && r.Action != ActionRemove:
		return errors.New("unknown action")
	case r.Action != ActionDevices && !deviceName.MatchString(r.Device):
		return errors.New("the device name may contain letters, digits, - and _ only")
	case r.Password == "" && strings.TrimSpace(r.Key) == "":
		return errors.New("enter the server's password, or a private key")
	}
	return nil
}

func (r *Request) auth() ([]ssh.AuthMethod, error) {
	if strings.TrimSpace(r.Key) != "" {
		signer, err := ssh.ParsePrivateKey([]byte(r.Key))
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(r.Key), []byte(r.Password))
		}
		if err != nil {
			return nil, errors.New("the private key could not be read; if it has a passphrase, enter it as the password")
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return []ssh.AuthMethod{ssh.Password(r.Password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
		answers := make([]string, len(questions))
		for i := range answers {
			answers[i] = r.Password
		}
		return answers, nil
	})}, nil
}

// server is an open session on the machine.
type server struct {
	client *ssh.Client
	root   bool   // no sudo needed
	free   bool   // sudo asks for no password
	sudo   string // password for sudo
	have   string // what "chimera-server version" says, or none
	arch   string
}

func dial(ctx context.Context, r Request) (*server, error) {
	auth, err := r.auth()
	if err != nil {
		return nil, err
	}
	var seen string
	config := &ssh.ClientConfig{User: r.User, Auth: auth, Timeout: 20 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			seen = ssh.FingerprintSHA256(key)
			if r.Fingerprint != seen {
				// Stop before the password is sent to anyone.
				return errors.New("host key not confirmed")
			}
			return nil
		}}
	address := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	conn, err := (&net.Dialer{Timeout: config.Timeout}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("no answer from %s: check the address, and that SSH is allowed in the provider's firewall", address)
	}
	_ = conn.SetDeadline(time.Now().Add(config.Timeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		conn.Close()
		if seen != "" && seen != r.Fingerprint {
			return nil, &UnknownHostError{Fingerprint: seen}
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, errors.New("the server refused the user name, password or key")
		}
		return nil, errors.New("the SSH connection could not be opened")
	}
	_ = conn.SetDeadline(time.Time{})
	return &server{client: ssh.NewClient(c, chans, reqs)}, nil
}

// run executes a command and returns its output. Input goes to its standard
// input; with asRoot it runs through sudo when the user is not root.
func (s *server) run(ctx context.Context, command string, asRoot bool, input io.Reader) (string, error) {
	session, err := s.client.NewSession()
	if err != nil {
		return "", errors.New("the SSH connection was lost")
	}
	defer session.Close()
	var out, errs bytes.Buffer
	session.Stdout, session.Stderr = &limited{b: &out, max: 1 << 20}, &limited{b: &errs, max: 64 << 10}
	if asRoot && !s.root {
		if s.free {
			command = "sudo -n bash -c " + quote(command)
		} else {
			// -k: always ask, so that the password never ends up in the input
			// of the command itself.
			command = "sudo -k -S -p '' bash -c " + quote(command)
			pass := io.Reader(strings.NewReader(s.sudo + "\n"))
			if input != nil {
				pass = io.MultiReader(pass, input)
			}
			input = pass
		}
	}
	session.Stdin = input
	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case err = <-done:
	}
	if err != nil {
		return out.String(), &commandError{detail: lastLine(errs.String(), out.String())}
	}
	return out.String(), nil
}

type commandError struct{ detail string }

func (e *commandError) Error() string { return e.detail }

// limited keeps a misbehaving server from filling the app's memory.
type limited struct {
	b   *bytes.Buffer
	max int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room > 0 {
		l.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

var secretLine = regexp.MustCompile(`(?i)(key|cert|pass)\w*\s*[=:]`)

// lastLine is the last thing a command said, without anything secret.
func lastLine(texts ...string) string {
	for _, text := range texts {
		lines := strings.Split(strings.TrimSpace(text), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			l := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[i]), "Error:"))
			if l != "" && !secretLine.MatchString(l) {
				return l[:min(len(l), 300)]
			}
		}
	}
	return "the command failed without a message"
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// open connects, and finds out what is there.
func open(ctx context.Context, r Request, o Options) (*server, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	if !versionNum.MatchString(o.Version) {
		return nil, errors.New("this build has no release version, so there is no server package for it")
	}
	o.say("Connecting to %s…", r.Host)
	s, err := dial(ctx, r)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			s.client.Close()
		}
	}()

	who, err := s.run(ctx, "id -u; uname -s; uname -m", false, nil)
	facts := strings.Fields(who)
	if err != nil || len(facts) < 3 {
		return nil, errors.New("the server did not answer a simple command")
	}
	if facts[1] != "Linux" {
		return nil, fmt.Errorf("the server runs %s; Chimera needs Linux", facts[1])
	}
	arch := map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[facts[2]]
	if arch == "" {
		return nil, fmt.Errorf("Chimera does not run on this processor: %s", facts[2])
	}
	s.root, s.sudo = facts[0] == "0", r.Password
	if !s.root {
		_, err := s.run(ctx, "sudo -n true", false, nil)
		s.free = err == nil
		if _, err := s.run(ctx, "true", true, nil); err != nil {
			return nil, fmt.Errorf("the user %s may not become administrator (sudo) with this password; use root", r.User)
		}
	}

	have, err := s.run(ctx, `if [ -x /usr/local/sbin/chimera-server ] && [ -f /etc/chimera/setup.env ]; then /usr/local/sbin/chimera-server version; else echo none; fi`, true, nil)
	if err != nil {
		return nil, fmt.Errorf("the server could not be examined: %w", err)
	}
	s.have, s.arch, ok = strings.TrimSpace(have), arch, true
	return s, nil
}

func (o Options) say(format string, args ...any) {
	if o.Say != nil {
		o.Say(fmt.Sprintf(format, args...))
	}
}

// unpacked gives f the command that runs the setup script of this version on
// the server, and cleans up after it.
func (s *server) unpacked(ctx context.Context, o Options, f func(script string) error) error {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	dir := "/root/.chimera-setup-" + hex.EncodeToString(suffix)
	name := fmt.Sprintf("chimera-server-%s-linux-%s", o.Version, s.arch)
	defer func() {
		clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_, _ = s.run(clean, "rm -rf -- "+dir, true, nil)
	}()
	if err := s.fetch(ctx, dir, name, o, o.say); err != nil {
		return err
	}
	return f("cd " + dir + "/" + name + " && bash chimera-setup.sh ")
}

// Run sets the server up. The steps are the ones of the setup guide.
func Run(ctx context.Context, r Request, o Options) (result Result, err error) {
	if err := r.Validate(); err != nil {
		return Result{}, err
	}
	s, err := open(ctx, r, o)
	if err != nil {
		return Result{}, err
	}
	defer s.client.Close()
	stopped := context.AfterFunc(ctx, func() { s.client.Close() })
	defer stopped()
	err = s.unpacked(ctx, o, func(script string) error {
		if r.Action != "" {
			result, err = s.manage(ctx, r, o, script)
		} else {
			result, err = s.enrol(ctx, r, o, script)
		}
		return err
	})
	return result, err
}

// manage lists the server's devices, after removing one if asked to.
func (s *server) manage(ctx context.Context, r Request, o Options, script string) (Result, error) {
	if s.have == "none" {
		return Result{}, errors.New("Chimera is not installed on this server")
	}
	if r.Action == ActionRemove {
		o.say("Removing %s…", r.Device)
		if _, err := s.run(ctx, script+"remove-client "+r.Device, true, nil); err != nil {
			return Result{}, fmt.Errorf("the device could not be removed: %w", err)
		}
		o.say("%s is locked out.", r.Device)
	}
	out, err := s.run(ctx, script+"list-clients", true, nil)
	if err != nil {
		return Result{}, fmt.Errorf("the devices could not be read: %w", err)
	}
	devices := []Device{}
	for line := range strings.Lines(out) {
		if f := strings.Fields(line); len(f) == 2 && deviceName.MatchString(f[0]) && net.ParseIP(f[1]) != nil {
			devices = append(devices, Device{Name: f[0], Address: f[1]})
		}
	}
	return Result{Name: r.Host, Devices: devices}, nil
}

func (s *server) enrol(ctx context.Context, r Request, o Options, script string) (Result, error) {
	say, have, installed := o.say, s.have, s.have != "none"
	if installed {
		if v := have; !strings.HasSuffix(v, " "+o.Version) {
			say("Updating %s to %s…", v, o.Version)
			if _, err := s.run(ctx, script+"update", true, nil); err != nil {
				return Result{}, fmt.Errorf("the update failed: %w", err)
			}
		}
		say("Adding %s to the server…", r.Device)
		if _, err := s.run(ctx, script+"add-client "+r.Device, true, nil); err != nil {
			return Result{}, fmt.Errorf("the device could not be added: %w", err)
		}
	} else {
		say("Installing the server (about a minute)…")
		out, err := s.run(ctx, script+"install --client "+r.Device, true, nil)
		if err != nil {
			return Result{}, fmt.Errorf("the installation failed: %w", err)
		}
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, "Leaving it alone") || strings.HasPrefix(l, "WARNING") {
				say("%s", strings.TrimSpace(l))
			}
		}
	}

	saved, err := s.run(ctx, "cat -- /etc/chimera/clients/"+r.Device+".conf", true, nil)
	profile := strings.TrimSpace(saved)
	if err != nil || !strings.Contains("\n"+profile, "\n[Interface]") { // comments come first
		return Result{}, errors.New("the server is set up, but its profile could not be read")
	}
	say("Checking the server…")
	if out, err := s.run(ctx, script+"check", true, nil); err != nil {
		for _, l := range strings.Split(out, "\n") {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "PROBLEM") {
				say("The server reports: %s", strings.TrimSpace(strings.TrimPrefix(l, "PROBLEM")))
			}
		}
	}
	if out, err := s.run(ctx, "grep -hE '^(PORT|SPARES|AP_[A-Z0-9]*_PORT)=' /etc/chimera/setup.env", true, nil); err == nil {
		if ports := openPorts(out); ports != "" {
			say("If your provider has its own firewall, allow there: %s", ports)
		}
	}
	return Result{Name: r.Host + " (" + r.Device + ")", Profile: profile}, nil
}

// openPorts turns the setup's settings into the list for a provider's firewall.
func openPorts(env string) string {
	v := map[string]string{}
	for _, l := range strings.Split(env, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			v[key] = strings.NewReplacer(`\ `, " ", "'", "").Replace(value)
		}
	}
	var udp []string
	for _, p := range strings.Fields(v["PORT"] + " " + v["SPARES"] + " " + v["AP_QUIC_PORT"] + " " + v["AP_HTTP3_PORT"]) {
		if _, err := strconv.Atoi(p); err == nil {
			udp = append(udp, p)
		}
	}
	if len(udp) == 0 {
		return ""
	}
	out := "UDP " + strings.Join(udp, ", ")
	if _, err := strconv.Atoi(v["AP_TLS_PORT"]); err == nil {
		out += "; TCP " + v["AP_TLS_PORT"]
	}
	return out
}

// fetch puts the unpacked server package into dir on the server: from this
// computer when it is there, otherwise from the release page.
func (s *server) fetch(ctx context.Context, dir, name string, o Options, say func(string, ...any)) error {
	unpack := " && tar -xzf " + name + ".tar.gz && test -f " + name + "/chimera-setup.sh"
	begin := "umask 077 && mkdir -p -- " + dir + " && cd " + dir + " && "
	if o.PackageDir != "" {
		f, err := os.Open(filepath.Join(o.PackageDir, name+".tar.gz"))
		if err == nil {
			defer f.Close()
			say("Copying the server package…")
			if _, err := s.run(ctx, begin+"cat > "+name+".tar.gz"+unpack, true, f); err != nil {
				return fmt.Errorf("the server package could not be copied: %w", err)
			}
			return nil
		}
	}
	say("Downloading the server package on the server…")
	base := releases + o.Version
	get := `get() { if command -v curl >/dev/null; then curl -fsSL --retry 3 -o "$2" "$1"; else wget -q -O "$2" "$1"; fi; } && `
	check := " && grep -F ' " + name + ".tar.gz' SHA256SUMS | sed 's# \\./# #' > sum && test -s sum && sha256sum -c sum >/dev/null"
	command := begin + get + "get " + base + "/" + name + ".tar.gz " + name + ".tar.gz && get " + base + "/SHA256SUMS SHA256SUMS" + check + unpack
	if _, err := s.run(ctx, command, true, nil); err != nil {
		return fmt.Errorf("the server could not download the package of version %s: %w", o.Version, err)
	}
	return nil
}
