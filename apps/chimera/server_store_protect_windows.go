//go:build windows

// SPDX-License-Identifier: Apache-2.0
// Original Chimera contribution.
package main

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DPAPI ties the sealed collection to the current Windows user. The fixed
// entropy separates it from any other DPAPI blob this user owns.
var serverStoreEntropy = []byte("chimera.dev/servers/v1")

func dpapiBlob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func dpapiTake(out *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	src := unsafe.Slice(out.Data, out.Size)
	b := append([]byte(nil), src...)
	clear(src)
	return b
}

func protectServerStore(clear []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptProtectData(dpapiBlob(clear), nil, dpapiBlob(serverStoreEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, errors.New("windows could not protect the saved servers")
	}
	return dpapiTake(&out), nil
}

func unprotectServerStore(sealed []byte) ([]byte, error) {
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(dpapiBlob(sealed), nil, dpapiBlob(serverStoreEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, errServerStore
	}
	return dpapiTake(&out), nil
}
