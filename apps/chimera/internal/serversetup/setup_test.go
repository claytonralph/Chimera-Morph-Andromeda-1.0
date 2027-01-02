// SPDX-License-Identifier: Apache-2.0

package serversetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

const testPassword = "correct horse"

// fakeServer is an SSH server that answers commands like a Linux machine.
type fakeServer struct {
	address, fingerprint string
	mu                   sync.Mutex
	commands             []string
	uploaded             int
	logins               int
	answer               func(command string, input []byte) (string, int)
}

func startFake(t *testing.T, answer func(string, []byte) (string, int)) *fakeServer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{fingerprint: ssh.FingerprintSHA256(signer.PublicKey()), answer: answer}
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		f.mu.Lock()
		f.logins++
		f.mu.Unlock()
		if string(p) != testPassword {
			return nil, errors.New("no")
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f.address = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c, config)
		}
	}()
	return f
}

func (f *fakeServer) serve(c net.Conn, config *ssh.ServerConfig) {
	conn, channels, requests, err := ssh.NewServerConn(c, config)
	if err != nil {
		c.Close()
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for ch := range channels {
		channel, in, err := ch.Accept()
		if err != nil {
			return
		}
		go func() {
			defer channel.Close()
			for r := range in {
				if r.Type != "exec" {
					_ = r.Reply(false, nil)
					continue
				}
				var p struct{ Command string }
				_ = ssh.Unmarshal(r.Payload, &p)
				_ = r.Reply(true, nil)
				input, _ := io.ReadAll(channel)
				f.mu.Lock()
				f.commands = append(f.commands, p.Command)
				if strings.Contains(p.Command, "cat > chimera-server") {
					f.uploaded = len(input)
				}
				f.mu.Unlock()
				out, code := f.answer(p.Command, input)
				_, _ = io.WriteString(channel, out)
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
				return
			}
		}()
	}
}

func (f *fakeServer) request(t *testing.T) Request {
	host, port, err := net.SplitHostPort(f.address)
	if err != nil {
		t.Fatal(err)
	}
	r := Request{Host: host, User: "root", Password: testPassword, Device: "laptop", Fingerprint: f.fingerprint}
	r.Port, _ = net.LookupPort("tcp", port)
	return r
}

func (f *fakeServer) all() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.commands, "\n")
}

const testProfile = "# Chimera client profile \"laptop\"\n\n[Interface]\nPrivateKey = secret\n[Peer]\nEndpoint = 203.0.113.7:51820"

func linux(uid, have string) func(string, []byte) (string, int) {
	return func(c string, _ []byte) (string, int) {
		switch {
		case strings.HasPrefix(c, "id -u"):
			return uid + "\nLinux\nx86_64\n", 0
		case c == "sudo -n true":
			return "", 1
		case strings.Contains(c, "echo none"):
			return have + "\n", 0
		case strings.Contains(c, "cat -- /etc/chimera/clients/laptop.conf"):
			return testProfile + "\n", 0
		case strings.Contains(c, "setup.env") && strings.Contains(c, "grep"):
			return "PORT=51820\nSPARES=4500\\ 3478\nAP_QUIC_PORT=8443\nAP_HTTP3_PORT=443\nAP_TLS_PORT=443\n", 0
		}
		return "", 0
	}
}

func TestSetupInstallsUpdatesAndEnrols(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "chimera-server-1.2.3-linux-amd64.tar.gz"), make([]byte, 100000), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, uid, have string
		want, not       []string
	}{
		{"new server", "0", "none", []string{"install --client laptop"}, []string{"add-client", " update", "sudo"}},
		{"same version", "0", "Chimera server 1.2.3", []string{"add-client laptop"}, []string{"install --client", "chimera-setup.sh update"}},
		{"older version", "0", "Chimera server 1.0.5", []string{"chimera-setup.sh update", "add-client laptop"}, []string{"install --client"}},
		{"not root", "1000", "none", []string{"sudo -k -S -p '' bash -c", "install --client laptop"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFake(t, linux(tc.uid, tc.have))
			var steps []string
			got, err := Run(t.Context(), f.request(t), Options{Version: "1.2.3", PackageDir: dir, Say: func(s string) { steps = append(steps, s) }})
			if err != nil {
				t.Fatal(err)
			}
			if got.Profile != testProfile {
				t.Fatalf("profile %q", got.Profile)
			}
			all, said := f.all(), strings.Join(steps, "\n")
			for _, w := range tc.want {
				if !strings.Contains(all, w) {
					t.Errorf("never ran %q", w)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(all, n) {
					t.Errorf("ran %q", n)
				}
			}
			if !strings.Contains(all, "rm -rf -- /root/.chimera-setup-") {
				t.Error("left its folder on the server")
			}
			if strings.Contains(all+said, testPassword) || strings.Contains(said, "secret") {
				t.Error("a secret was put into a command or message")
			}
			if !strings.Contains(said, "UDP 51820, 4500, 3478, 8443, 443; TCP 443") {
				t.Errorf("does not say which ports to open: %s", said)
			}
			extra := 0
			if tc.uid != "0" {
				extra = len(testPassword) + 1
			}
			if f.uploaded != 100000+extra {
				t.Errorf("uploaded %d bytes", f.uploaded)
			}
		})
	}
}

// Nothing secret goes to a server the user has not confirmed.
func TestSetupStopsBeforeThePasswordAtAnUnknownServer(t *testing.T) {
	f := startFake(t, linux("0", "none"))
	r := f.request(t)
	for _, claimed := range []string{"", "SHA256:something-else"} {
		r.Fingerprint = claimed
		_, err := Run(t.Context(), r, Options{Version: "1.2.3"})
		var unknown *UnknownHostError
		if !errors.As(err, &unknown) || unknown.Fingerprint != f.fingerprint {
			t.Fatalf("got %v", err)
		}
	}
	if f.logins != 0 || f.all() != "" {
		t.Fatal("something was sent to an unconfirmed server")
	}
}

func TestSetupSaysWhatWentWrong(t *testing.T) {
	f := startFake(t, func(c string, in []byte) (string, int) {
		if strings.Contains(c, "install --client") {
			return "PrivateKey = abc\nError: /dev/net/tun is missing; enable TUN\n", 1
		}
		return linux("0", "none")(c, in)
	})
	_, err := Run(t.Context(), f.request(t), Options{Version: "1.2.3"})
	if err == nil || !strings.Contains(err.Error(), "/dev/net/tun is missing") || strings.Contains(err.Error(), "abc") {
		t.Fatalf("got %v", err)
	}
	r := f.request(t)
	r.Password = "wrong"
	if _, err := Run(t.Context(), r, Options{Version: "1.2.3"}); err == nil || !strings.Contains(err.Error(), "refused the user name, password or key") {
		t.Fatalf("got %v", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Run(stopped, f.request(t), Options{Version: "1.2.3"}); err == nil {
		t.Fatal("a cancelled setup went on")
	}
}

func TestRequestRejectsWhatCouldReachAShell(t *testing.T) {
	good := Request{Host: "203.0.113.7", Password: "x", Device: "laptop"}
	if err := good.Validate(); err != nil || good.Port != 22 || good.User != "root" {
		t.Fatalf("%v %+v", err, good)
	}
	for _, change := range []func(*Request){
		func(r *Request) { r.Device = "a; reboot" },
		func(r *Request) { r.Device = "-x" },
		func(r *Request) { r.Host = "-oProxyCommand=x" },
		func(r *Request) { r.Host = "" },
		func(r *Request) { r.User = "root;id" },
		func(r *Request) { r.Port = 70000 },
		func(r *Request) { r.Password = "" },
	} {
		r := good
		change(&r)
		if r.Validate() == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	if _, err := Run(t.Context(), good, Options{Version: "1.2.3'; reboot"}); err == nil {
		t.Error("a strange version was accepted")
	}
}

func TestDevicesAreListedAndRemoved(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "chimera-server-1.2.3-linux-amd64.tar.gz"), make([]byte, 10), 0o600); err != nil {
		t.Fatal(err)
	}
	f := startFake(t, func(c string, in []byte) (string, int) {
		if strings.Contains(c, "list-clients") {
			return "laptop 10.203.71.2\nphone 10.203.71.3\n$(reboot) 10.203.71.4\nsomething else entirely\n", 0
		}
		return linux("0", "Chimera server 1.0.5")(c, in)
	})
	r, o := f.request(t), Options{Version: "1.2.3", PackageDir: dir}
	r.Action, r.Device = ActionDevices, ""
	got, err := Run(t.Context(), r, o)
	if err != nil || len(got.Devices) != 2 || got.Devices[1] != (Device{Name: "phone", Address: "10.203.71.3"}) || got.Profile != "" {
		t.Fatal(got, err)
	}
	if all := f.all(); strings.Contains(all, "remove-client") || strings.Contains(all, "add-client") || strings.Contains(all, "sh update") {
		t.Fatal("looking at the devices changed the server")
	}
	r.Action, r.Device = ActionRemove, "phone"
	if _, err := Run(t.Context(), r, o); err != nil || !strings.Contains(f.all(), "remove-client phone") {
		t.Fatal(err)
	}
	r.Device = ""
	if r.Validate() == nil {
		t.Fatal("accepted a removal without a name")
	}
}
