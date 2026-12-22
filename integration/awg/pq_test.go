// SPDX-License-Identifier: Apache-2.0

package awgadapter

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func pqTestKeys(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func TestPQPlanFromProfile(t *testing.T) {
	cpriv, cpub := pqTestKeys(t)
	_, spub := pqTestKeys(t)
	raw := make([]byte, 32)
	raw[0] = 7
	psk := base64.StdEncoding.EncodeToString(raw)
	profile := "[Interface]\nPrivateKey = " + cpriv + "\nAddress = 10.203.71.3/24\nChimeraPQ = true\nPQControl = 10.203.71.1:51831\n\n[Peer]\nPublicKey = " + spub + "\nPresharedKey = " + psk + "\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 10.203.71.0/24\n"
	cfg, err := parseConfig(profile)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := newPQPlan(cfg)
	if err != nil || plan == nil || plan.server || plan.control.String() != "10.203.71.1:51831" || len(plan.peers) != 1 {
		t.Fatalf("plan %+v %v", plan, err)
	}
	wantLocal, _ := base64.StdEncoding.DecodeString(cpub)
	if hex.EncodeToString(plan.local[:]) != hex.EncodeToString(wantLocal) || plan.peers[0].base[0] != 7 {
		t.Fatal("wrong keys in plan")
	}
	// An incomplete post-quantum profile is refused rather than silently
	// running without renewal.
	for name, bad := range map[string]string{
		"no preshared key":    strings.Replace(profile, "PresharedKey = "+psk+"\n", "", 1),
		"no exchange address": strings.Replace(profile, "PQControl = 10.203.71.1:51831\n", "", 1),
		"address outside":     strings.Replace(profile, "10.203.71.1:51831", "10.9.9.1:51831", 1),
		"address without on":  strings.Replace(profile, "ChimeraPQ = true\n", "", 1),
	} {
		if _, err := parseConfig(bad); err == nil {
			t.Fatal("accepted:", name)
		}
	}
	off, err := parseConfig(strings.Replace(strings.Replace(profile, "ChimeraPQ = true\n", "", 1), "PQControl = 10.203.71.1:51831\n", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := newPQPlan(off); p != nil || err != nil {
		t.Fatal("plan without ChimeraPQ")
	}
}

func TestPeerHandshakeTimes(t *testing.T) {
	a, b := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	raw := "private_key=" + strings.Repeat("11", 32) + "\npublic_key=" + a + "\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\npublic_key=" + b + "\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n"
	got := peerHandshakeTimes(raw)
	ka, _ := hexKey(a)
	kb, _ := hexKey(b)
	if !got[ka].Equal(time.Unix(1700000000, 5)) {
		t.Fatal("handshake time lost", got)
	}
	if _, ok := got[kb]; ok {
		t.Fatal("a peer without a handshake reported one")
	}
}
