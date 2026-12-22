// SPDX-License-Identifier: Apache-2.0

package door

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t testing.TB) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{c, k, pool}
}

func (ca *testCA) device(t testing.TB, usage x509.ExtKeyUsage) (tls.Certificate, [32]byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "device"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, sha256.Sum256(der)
}

func ekm(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestProofAdmitsOnlyThePinnedDeviceOnThisSession(t *testing.T) {
	ca := newCA(t)
	dev, pin := ca.device(t, x509.ExtKeyUsageClientAuth)
	other, otherPin := ca.device(t, x509.ExtKeyUsageClientAuth)
	v, err := NewVerifier(ca.pool, [][32]byte{pin})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := Prove(dev, ekm(1), PurposeTLS)
	if err != nil {
		t.Fatal(err)
	}
	leaf, got, err := v.Check(proof, ekm(1), PurposeTLS, time.Now())
	if err != nil || got != pin || leaf == nil {
		t.Fatalf("own proof refused: %v", err)
	}
	if _, _, err := v.Check(proof, ekm(2), PurposeTLS, time.Now()); err == nil {
		t.Fatal("a proof replayed on another session was accepted")
	}
	if _, _, err := v.Check(proof, ekm(1), PurposeHTTP3, time.Now()); err == nil {
		t.Fatal("a proof for one transport was accepted on another")
	}
	if _, _, err := v.Check(proof, ekm(1), PurposeTLS, time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("an expired device certificate was accepted")
	}
	op, _ := Prove(other, ekm(1), PurposeTLS)
	if _, _, err := v.Check(op, ekm(1), PurposeTLS, time.Now()); err == nil {
		t.Fatal("an unpinned device from the same CA was accepted")
	}
	// A pinned certificate signed by someone else's key: the signature fails.
	forged := append([]byte(nil), proof...)
	forged[len(forged)-5] ^= 0xff
	if _, _, err := v.Check(forged, ekm(1), PurposeTLS, time.Now()); err == nil {
		t.Fatal("a corrupted signature was accepted")
	}
	// The pinned certificate must also chain to the CA and be a client cert.
	srv, srvPin := ca.device(t, x509.ExtKeyUsageServerAuth)
	v2, _ := NewVerifier(ca.pool, [][32]byte{srvPin, otherPin})
	sp, _ := Prove(srv, ekm(1), PurposeTLS)
	if _, _, err := v2.Check(sp, ekm(1), PurposeTLS, time.Now()); err == nil {
		t.Fatal("a server certificate was admitted as a device")
	}
	if _, err := NewVerifier(ca.pool, [][32]byte{pin, pin}); err == nil {
		t.Fatal("duplicate pins accepted")
	}
}

func TestKnockIsToldApartFromWebTrafficInTwoBytes(t *testing.T) {
	ca := newCA(t)
	dev, _ := ca.device(t, x509.ExtKeyUsageClientAuth)
	proof, _ := Prove(dev, ekm(3), PurposeTLS)
	sizes := map[int]bool{}
	for range 8 {
		var buf bytes.Buffer
		if err := WriteKnock(&buf, proof); err != nil {
			t.Fatal(err)
		}
		sizes[buf.Len()] = true
		consumed, got, err := ReadKnock(&buf)
		if err != nil || got == nil || !bytes.Equal(consumed[2:], got) || !bytes.HasPrefix(got, proof) {
			t.Fatalf("knock not read back: %v", err)
		}
	}
	if len(sizes) < 4 {
		t.Fatalf("knock sizes barely vary: %v", sizes)
	}
	for _, req := range []string{"GET / HTTP/1.1\r\n", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "HEAD /x HTTP/1.0\r\n", "\x16\x03\x01"} {
		r := strings.NewReader(req)
		consumed, got, err := ReadKnock(r)
		if err != nil || got != nil || string(consumed) != req[:2] {
			t.Fatalf("%q: consumed %q proof %v err %v", req, consumed, got != nil, err)
		}
	}
	// A short read returns what was consumed so it can be replayed.
	consumed, got, err := ReadKnock(bytes.NewReader([]byte{0x01, 0x00, 'x'}))
	if err == nil || got != nil || !bytes.Equal(consumed, []byte{0x01, 0x00, 'x'}) {
		t.Fatalf("partial knock: %q %v %v", consumed, got, err)
	}
}

func TestSelfSignedLooksLikeAStockCertificateAndVerifiesByIP(t *testing.T) {
	ip := net.ParseIP("203.0.113.7")
	der, key, err := SelfSigned("vps-4821.example-hosting.net", []net.IP{ip})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	if c.Subject.CommonName != "vps-4821.example-hosting.net" || c.Issuer.CommonName != c.Subject.CommonName || c.IsCA {
		t.Fatalf("unexpected subject/issuer %v / %v", c.Subject, c.Issuer)
	}
	if strings.Contains(strings.ToLower(string(der)), "chimera") {
		t.Fatal("certificate names Chimera")
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	for _, name := range []string{"203.0.113.7", "vps-4821.example-hosting.net"} {
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, DNSName: name}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := x509.ParsePKCS8PrivateKey(key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := SelfSigned("bad name!", nil); err == nil {
		t.Fatal("invalid host name accepted")
	}
}

func TestSiteServesPagesButNeverListsOrAcceptsOtherMethods(t *testing.T) {
	s, err := NewSite("", []byte("seed-a"), `h3=":443"; ma=86400`)
	if err != nil {
		t.Fatal(err)
	}
	get := func(method, path string) *http.Response {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec.Result()
	}
	r := get("GET", "/")
	body, _ := io.ReadAll(r.Body)
	if r.StatusCode != 200 || !bytes.Contains(body, []byte("<!DOCTYPE html>")) || r.Header.Get("Alt-Svc") == "" || r.Header.Get("Last-Modified") == "" {
		t.Fatalf("index: %d %q %v", r.StatusCode, body, r.Header)
	}
	if bytes.Contains(bytes.ToLower(body), []byte("chimera")) {
		t.Fatal("website names Chimera")
	}
	if r := get("GET", "/robots.txt"); r.StatusCode != 200 {
		t.Fatalf("robots: %d", r.StatusCode)
	}
	if r := get("GET", "/nope"); r.StatusCode != 404 {
		t.Fatalf("missing page: %d", r.StatusCode)
	}
	if r := get("GET", "/notes/"); r.StatusCode != 404 {
		t.Fatalf("directory listed: %d", r.StatusCode)
	}
	for _, m := range []string{"POST", "PUT", "CONNECT", "DELETE"} {
		if r := get(m, "/"); r.StatusCode != 405 || r.Header.Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s: %d", m, r.StatusCode)
		}
	}
}

func TestEveryServerGetsItsOwnWebsite(t *testing.T) {
	seen := map[string]bool{}
	kinds := map[string]bool{}
	for i := range 40 {
		files, err := GenerateSite(binary.BigEndian.AppendUint32(nil, uint32(i)), "")
		if err != nil {
			t.Fatal(err)
		}
		idx := string(files["index.html"])
		if seen[idx] {
			t.Fatalf("two servers share a front page (seed %d)", i)
		}
		seen[idx] = true
		switch {
		case strings.Contains(idx, "<h2>Notes</h2>"):
			kinds["notes"] = true
			for n, b := range files {
				if strings.HasPrefix(n, "notes/") && !strings.Contains(idx, "/"+n) {
					t.Fatalf("note %s is not linked", n)
				}
				_ = b
			}
		case strings.Contains(idx, "<h2>Features</h2>"):
			kinds["project"] = true
		default:
			kinds["rebuild"] = true
		}
	}
	if len(kinds) != 3 {
		t.Fatalf("site kinds %v", kinds)
	}
	a, _ := GenerateSite([]byte("same"), "")
	b, _ := GenerateSite([]byte("same"), "")
	if !bytes.Equal(a["index.html"], b["index.html"]) {
		t.Fatal("a server's site changes between restarts")
	}
}

func TestWriteSiteKeepsTheOperatorsOwnSite(t *testing.T) {
	dir := t.TempDir()
	if err := WriteSite(dir, []byte("s"), "example.org"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	if !bytes.Contains(b, []byte("example.org")) {
		t.Fatal("site title not used")
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteSite(dir, []byte("other"), ""); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "index.html")); string(b) != "mine" {
		t.Fatal("operator's index.html overwritten")
	}
	s, err := NewSite(dir, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Body.String() != "mine" {
		t.Fatalf("site dir not served: %q", rec.Body.String())
	}
}

// The site server speaks HTTP/2 to connections that negotiated h2 and reach
// it already decrypted, as decoy connections do.
func TestSiteServerSpeaksHTTP2OnDecryptedConnections(t *testing.T) {
	s, _ := NewSite("", []byte("h2"), "")
	srv := NewSiteServer(s)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	tr := &http.Transport{Protocols: &p}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "http://"+ln.Addr().String()+"/", nil)
	r, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.ProtoMajor != 2 || r.StatusCode != 200 {
		t.Fatalf("got %s %d", r.Proto, r.StatusCode)
	}
}

func FuzzDoorProof(f *testing.F) {
	ca := newCA(f)
	dev, pin := ca.device(f, x509.ExtKeyUsageClientAuth)
	v, _ := NewVerifier(ca.pool, [][32]byte{pin})
	proof, _ := Prove(dev, ekm(9), PurposeQUIC)
	var knock bytes.Buffer
	_ = WriteKnock(&knock, proof)
	f.Add(proof)
	f.Add(knock.Bytes())
	f.Add([]byte("GET / HTTP/1.1\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, _, err := v.Check(b, ekm(9), PurposeQUIC, time.Now()); err == nil && !bytes.HasPrefix(b, proof[:len(proof)-80]) {
			t.Fatal("a proof that is not the device's was accepted")
		}
		consumed, got, _ := ReadKnock(bytes.NewReader(b))
		if !bytes.HasPrefix(b, consumed) || len(got) > maxKnock {
			t.Fatal("knock reader consumed bytes it cannot hand back")
		}
	})
}
