// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	tb "chimera.dev/tlsbridge"
)

func tlsCandidateConfig() Config {
	return Config{Interface: InterfaceConfig{InterfaceConfig: ProfileInterface{MTU: 1420, ListenPort: 51001, Carrier: CarrierConfig{Mode: "tls", Role: "client", Listen: "127.0.0.1:51002", RelayPorts: []string{"127.0.0.1:51002", "127.0.0.1:51003"}, Remote: "192.0.2.1:443", Cert: "missing.pem", Key: "missing.key", CA: "missing.ca", ServerName: "localhost"}}}, Peers: []PeerConfig{{Endpoint: "127.0.0.1:51002"}}}
}

func TestTLSCandidateFailedEndpointUpdateDoesNotConsumePort(t *testing.T) {
	_, _, _, cert, key, ca := tlsCandidateCerts(t)
	pair, roots, err := tb.LoadCredentials(cert, key, ca)
	if err != nil {
		t.Fatal(err)
	}
	cfg := tlsCandidateConfig()
	cfg.Interface.Carrier.Cert = cert
	cfg.Interface.Carrier.Key = key
	cfg.Interface.Carrier.CA = ca
	var o tlsCandidateOwner
	var selected string
	for i := 0; i < 2; i++ {
		_, err = o.startWithCredentials(context.Background(), cfg, pair, roots, func(endpoint string) error { selected = endpoint; return errors.New("fixture endpoint owner failure") })
		if err == nil {
			t.Fatal("endpoint owner failure accepted")
		}
		if selected != "127.0.0.1:51002" || o.next != 0 || o.active != nil {
			t.Fatal("failed setup consumed relay generation", selected, o.next)
		}
	}
}

func tlsCandidateCerts(t *testing.T) (tls.Certificate, *x509.CertPool, [32]byte, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, e = x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := func(n int64, usage x509.ExtKeyUsage) tls.Certificate {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(n), DNSNames: []string{"localhost"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		d, e := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{d}, PrivateKey: k}
	}
	server := leaf(2, x509.ExtKeyUsageServerAuth)
	client := leaf(3, x509.ExtKeyUsageClientAuth)
	write := func(name, kind string, data []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	key, e := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	return server, roots, sha256.Sum256(client.Certificate[0]), write("client.pem", "CERTIFICATE", client.Certificate[0]), write("client.key", "PRIVATE KEY", key), write("ca.pem", "CERTIFICATE", der)
}

func TestTLSCandidateUncertainStopLatches(t *testing.T) {
	_, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	release := make(chan struct{})
	o := tlsCandidateOwner{active: &managedCarrier{mode: "tls", cancel: cancel, done: done, stop: func() error { <-release; close(done); return nil }}}
	if e := o.stop(10 * time.Millisecond); e == nil {
		t.Fatal("expected timeout")
	}
	close(release)
	<-done
	if e := o.stop(time.Second); e == nil {
		t.Fatal("latch cleared")
	}
	if _, e := o.start(context.Background(), tlsCandidateConfig()); e == nil {
		t.Fatal("replacement allowed")
	}
}
