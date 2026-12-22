// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"chimera.dev/door"
)

// Chimera Autopilot credentials: a private carrier CA per server, one server
// certificate, one certificate per device. The setup script calls these
// operations; their output is profile text (it contains private keys).
var (
	autopilotInit   = flag.String("autopilot-init", "", "create the Autopilot carrier CA and server certificate in this directory (0700) and print the server's Autopilot lines")
	autopilotClient = flag.String("autopilot-client", "", "issue a device certificate from the Autopilot CA in this directory and print the device's Autopilot lines (contains its private key)")
	// The website disguise, with --autopilot-init: the server shows everyone
	// an ordinary self-signed website certificate and website.
	autopilotSiteName = flag.String("autopilot-site-name", "", "with --autopilot-init: turn on the website disguise; the website certificate is named after this host name (the machine's name, like a stock certificate)")
	autopilotEndpoint = flag.String("autopilot-endpoint", "", "with --autopilot-site-name: the server's public IPv4 address (the website certificate is valid for it; clients connect to it without sending a server name)")
	autopilotDomain   = flag.String("autopilot-domain", "", "with --autopilot-site-name: a domain that points at the server; the certificate and website are named after it and clients send it as the server name")
	autopilotSiteDir  = flag.String("autopilot-site-dir", "", "with --autopilot-init: folder of the website's files; a generated site is written there when it has no index.html")
)

// autopilotSiteFlags are the flags --autopilot-init accepts alongside it.
var autopilotSiteFlags = map[string]bool{"autopilot-site-name": true, "autopilot-endpoint": true, "autopilot-domain": true, "autopilot-site-dir": true}

const (
	autopilotCALifetime   = 20 * 365 * 24 * time.Hour
	autopilotLeafLifetime = 10 * 365 * 24 * time.Hour
)

// runAutopilotIssue handles the Autopilot operations. It returns false when
// neither was requested.
func runAutopilotIssue() bool {
	if *autopilotInit == "" && *autopilotClient == "" {
		return false
	}
	others := 0
	flag.Visit(func(f *flag.Flag) {
		if f.Name != "autopilot-init" && f.Name != "autopilot-client" && !(autopilotSiteFlags[f.Name] && *autopilotInit != "") {
			others++
		}
	})
	if others != 0 || (*autopilotInit != "" && *autopilotClient != "") {
		fmt.Fprintln(os.Stderr, "--autopilot-init (with its website options) and --autopilot-client are standalone operations")
		os.Exit(2)
	}
	var out string
	var err error
	if *autopilotInit != "" {
		out, err = autopilotInitDir(*autopilotInit)
		if err == nil {
			out, err = autopilotSiteInit(*autopilotInit, out, siteOptions{name: *autopilotSiteName, endpoint: *autopilotEndpoint, domain: *autopilotDomain, dir: *autopilotSiteDir})
		}
	} else {
		out, err = autopilotIssueClient(*autopilotClient)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "autopilot:", err)
		os.Exit(1)
	}
	fmt.Print(out)
	return true
}

type autopilotAuthority struct {
	dir        string
	ca         *x509.Certificate
	caKey      *ecdsa.PrivateKey
	serverName string
}

func autopilotInitDir(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		return "", errors.New("directory must be absolute")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); err == nil {
		return autopilotServerLines(dir)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	name := make([]byte, 6)
	if _, err := rand.Read(name); err != nil {
		return "", err
	}
	serverName := "chimera-" + hex.EncodeToString(name)
	now := time.Now().Add(-time.Hour)
	caTmpl := &x509.Certificate{
		SerialNumber: autopilotSerial(), Subject: pkix.Name{CommonName: "Chimera Autopilot CA"},
		NotBefore: now, NotAfter: now.Add(autopilotCALifetime), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLenZero: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	ca, _ := x509.ParseCertificate(caDER)
	a := &autopilotAuthority{dir: dir, ca: ca, caKey: caKey, serverName: serverName}
	srvDER, srvKey, err := a.issue(serverName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return "", err
	}
	caKeyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return "", err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{"ca.der", caDER}, {"ca.key", caKeyDER}, {"server.der", srvDER}, {"server.key", srvKey}, {"server-name", []byte(serverName + "\n")}} {
		if err := writePrivate(filepath.Join(dir, f.name), f.data); err != nil {
			return "", err
		}
	}
	return autopilotServerLines(dir)
}

func autopilotServerLines(dir string) (string, error) {
	read := func(n string) (string, error) {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return "", err
		}
		return base64.StdEncoding.EncodeToString(b), nil
	}
	ca, err := read("ca.der")
	if err != nil {
		return "", err
	}
	cert, err := read("server.der")
	if err != nil {
		return "", err
	}
	key, err := read("server.key")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("AutopilotCA = %s\nAutopilotCert = %s\nAutopilotKey = %s\n", ca, cert, key), nil
}

func loadAutopilotAuthority(dir string) (*autopilotAuthority, error) {
	caDER, err := os.ReadFile(filepath.Join(dir, "ca.der"))
	if err != nil {
		return nil, fmt.Errorf("no Autopilot CA in %s (run --autopilot-init first)", dir)
	}
	keyDER, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	name, err := os.ReadFile(filepath.Join(dir, "server-name"))
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	caKey, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("unexpected Autopilot CA key type")
	}
	return &autopilotAuthority{dir: dir, ca: ca, caKey: caKey, serverName: strings.TrimSpace(string(name))}, nil
}

var autopilotDeviceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// autopilotIssueClient prints a device's Autopilot lines. The last line is a
// comment carrying the device certificate pin for the server configuration.
func autopilotIssueClient(dir string) (string, error) {
	a, err := loadAutopilotAuthority(dir)
	if err != nil {
		return "", err
	}
	id := make([]byte, 6)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	der, key, err := a.issue("chimera-device-"+hex.EncodeToString(id), x509.ExtKeyUsageClientAuth)
	if err != nil {
		return "", err
	}
	defer clear(key)
	pin := sha256.Sum256(der)
	serverName, siteLine := a.serverName, ""
	if site, addr, ok := loadAutopilotSite(dir); ok {
		// Website disguise: the device trusts exactly the website certificate
		// and names the server by its address (no SNI) or its domain.
		serverName = addr
		siteLine = "AutopilotSite = " + base64.StdEncoding.EncodeToString(site) + "\n"
	}
	return fmt.Sprintf("ChimeraAutopilot = on\nAutopilotServerName = %s\nAutopilotCA = %s\n%sAutopilotCert = %s\nAutopilotKey = %s\n# autopilot-pin %s\n",
		serverName, base64.StdEncoding.EncodeToString(a.ca.Raw), siteLine, base64.StdEncoding.EncodeToString(der),
		base64.StdEncoding.EncodeToString(key), hex.EncodeToString(pin[:])), nil
}

type siteOptions struct{ name, endpoint, domain, dir string }

// autopilotSiteInit adds the website disguise to an Autopilot directory:
// a self-signed website certificate named like a stock web server's, and
// optionally the website's files. It keeps an existing certificate, so it
// is safe to run again; serverLines gains the website lines.
func autopilotSiteInit(dir, serverLines string, o siteOptions) (string, error) {
	if o.name == "" {
		if o.endpoint+o.domain != "" {
			return "", errors.New("--autopilot-endpoint and --autopilot-domain need --autopilot-site-name")
		}
		if _, _, ok := loadAutopilotSite(dir); !ok {
			if o.dir != "" {
				return "", errors.New("--autopilot-site-dir needs --autopilot-site-name")
			}
			return serverLines, nil
		}
	}
	if _, _, ok := loadAutopilotSite(dir); !ok {
		ip := net.ParseIP(o.endpoint).To4()
		if ip == nil {
			return "", errors.New("--autopilot-endpoint must be the server's IPv4 address")
		}
		cn, addr := o.name, ip.String()
		if o.domain != "" {
			if !door.ValidHost(o.domain) {
				return "", errors.New("--autopilot-domain is not a valid domain name")
			}
			cn, addr = o.domain, o.domain
		}
		if !door.ValidHost(cn) {
			return "", errors.New("--autopilot-site-name is not a valid host name")
		}
		der, key, err := door.SelfSigned(cn, []net.IP{ip})
		if err != nil {
			return "", err
		}
		defer clear(key)
		for _, f := range []struct {
			name string
			data []byte
		}{{"site.der", der}, {"site.key", key}, {"site-address", []byte(addr + "\n")}} {
			if err := writePrivate(filepath.Join(dir, f.name), f.data); err != nil {
				return "", err
			}
		}
	}
	site, addr, _ := loadAutopilotSite(dir)
	key, err := os.ReadFile(filepath.Join(dir, "site.key"))
	if err != nil {
		return "", err
	}
	defer clear(key)
	lines := serverLines + "AutopilotSite = " + base64.StdEncoding.EncodeToString(site) + "\nAutopilotSiteKey = " + base64.StdEncoding.EncodeToString(key) + "\n"
	if o.dir != "" {
		if !filepath.IsAbs(o.dir) {
			return "", errors.New("--autopilot-site-dir must be absolute")
		}
		title := ""
		if door.ValidHost(addr) {
			title = addr // the domain names the site
		}
		// The same seed the server uses for its built-in pages.
		seed := sha256.Sum256(append([]byte("chimera website\x00"), site...))
		if err := door.WriteSite(o.dir, seed[:], title); err != nil {
			return "", err
		}
		lines += "AutopilotSiteDir = " + o.dir + "\n"
	}
	return lines, nil
}

// loadAutopilotSite returns the website certificate and the name clients
// use for the server, when the directory has the website disguise.
func loadAutopilotSite(dir string) (der []byte, address string, ok bool) {
	der, err := os.ReadFile(filepath.Join(dir, "site.der"))
	if err != nil {
		return nil, "", false
	}
	a, err := os.ReadFile(filepath.Join(dir, "site-address"))
	if err != nil {
		return nil, "", false
	}
	return der, strings.TrimSpace(string(a)), true
}

func (a *autopilotAuthority) issue(cn string, usage x509.ExtKeyUsage) (der, keyDER []byte, err error) {
	if !autopilotDeviceName.MatchString(cn) {
		return nil, nil, errors.New("invalid certificate name")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Add(-time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: autopilotSerial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: now, NotAfter: now.Add(autopilotLeafLifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, BasicConstraintsValid: true,
	}
	if usage == x509.ExtKeyUsageServerAuth {
		tmpl.DNSNames = []string{cn}
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, a.ca, &key.PublicKey, a.caKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err = x509.MarshalPKCS8PrivateKey(key)
	return der, keyDER, err
}

func autopilotSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

func writePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
