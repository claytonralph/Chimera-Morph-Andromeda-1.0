// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// The desktop's local API and its files are the app's untrusted inputs.

func FuzzDecodeServerCollection(f *testing.F) {
	f.Add([]byte(`{"version":1,"profiles":[{"name":"Home","config":"x"}],"selected":0}`))
	f.Add([]byte(`{"version":1,"profiles":[],"selected":-1}`))
	f.Add([]byte(`{"version":1,"profiles":[{"name":"A","config":"x"},{"name":"a","config":"y"}],"selected":0}`))
	f.Add([]byte(`{"version":1,"profiles":null,"selected":-1,"x":1}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := decodeServerCollection(in)
		if err != nil {
			return
		}
		if c.validate() != nil {
			t.Fatal("decoded collection fails validation")
		}
		again, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		d, err := decodeServerCollection(again)
		if err != nil || !reflect.DeepEqual(c, d) {
			t.Fatalf("accepted collection does not round-trip: %v", err)
		}
	})
}

func FuzzReadConnectionRequest(f *testing.F) {
	f.Add([]byte(`{"config":"[Interface]\nPrivateKey = x","interface":"","record_endurance":false}`))
	f.Add([]byte(`{"config":1}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		_, _ = readConnectionRequest(bytes.NewReader(in))
	})
}
