// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func storeApp(t *testing.T) (*appServer, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Chimera", "servers.dat")
	return &appServer{origin: "http://127.0.0.1:1", token: strings.Repeat("a", 64), serverStorePathOverride: path}, path
}

func storeRequest(a *appServer, method, body string, origin bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, a.origin+"/api/servers", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+a.token)
	if origin {
		r.Header.Set("Origin", a.origin)
	}
	w := httptest.NewRecorder()
	a.authorized(a.servers)(w, r)
	return w
}

func TestServerStoreRoundTripIsPrivate(t *testing.T) {
	a, path := storeApp(t)
	if w := storeRequest(a, http.MethodGet, "", false); w.Code != 200 || !strings.Contains(w.Body.String(), `"stored":false`) {
		t.Fatal("empty store", w.Code, w.Body.String())
	}
	body := `{"version":1,"profiles":[{"name":"Home","config":"[Interface]\nPrivateKey = secret"}],"selected":0}`
	if w := storeRequest(a, http.MethodPut, body, true); w.Code != 200 || strings.Contains(w.Body.String(), "secret") {
		t.Fatal("put", w.Code, w.Body.String())
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("store mode %v", info.Mode().Perm())
		}
		dir, _ := os.Stat(filepath.Dir(path))
		if dir.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode %v", dir.Mode().Perm())
		}
	}
	w := storeRequest(a, http.MethodGet, "", false)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"Home"`) || !strings.Contains(w.Body.String(), `"selected":0`) {
		t.Fatal("reload", w.Body.String())
	}
	if w := storeRequest(a, http.MethodDelete, "", true); w.Code != 200 {
		t.Fatal("delete", w.Code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("store not removed")
	}
}

func TestServerStoreEmptyCollectionRemovesFile(t *testing.T) {
	a, path := storeApp(t)
	storeRequest(a, http.MethodPut, `{"version":1,"profiles":[{"name":"A","config":"x"}],"selected":0}`, true)
	if w := storeRequest(a, http.MethodPut, `{"version":1,"profiles":[],"selected":-1}`, true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("empty collection left a file")
	}
}

func TestServerStoreRejectsInvalidCollections(t *testing.T) {
	a, path := storeApp(t)
	for _, body := range []string{
		`{"version":2,"profiles":[],"selected":-1}`,
		`{"version":1,"profiles":[{"name":"A","config":"x"},{"name":"a","config":"y"}],"selected":0}`,
		`{"version":1,"profiles":[{"name":" A","config":"x"}],"selected":0}`,
		`{"version":1,"profiles":[{"name":"A\u0007","config":"x"}],"selected":0}`,
		`{"version":1,"profiles":[{"name":"A","config":""}],"selected":0}`,
		`{"version":1,"profiles":[{"name":"A","config":"x "}],"selected":0}`,
		`{"version":1,"profiles":[{"name":"A","config":"x"}],"selected":1}`,
		`{"version":1,"profiles":[],"selected":0}`,
		`{"version":1,"profiles":[{"name":"A","config":"x"}],"selected":0,"extra":1}`,
		`{"version":1,"selected":-1}`,
		`not json`,
		`{"version":1,"profiles":[],"selected":-1} {}`,
		`{"version":1,"profiles":[],"selected":-1} trailing`,
	} {
		if w := storeRequest(a, http.MethodPut, body, true); w.Code != http.StatusBadRequest {
			t.Fatalf("%s accepted with %d", body, w.Code)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("rejected collection written")
	}
}

func TestServerStoreRequiresTokenAndOrigin(t *testing.T) {
	a, path := storeApp(t)
	body := `{"version":1,"profiles":[{"name":"A","config":"x"}],"selected":0}`
	if w := storeRequest(a, http.MethodPut, body, false); w.Code != http.StatusForbidden {
		t.Fatal("put without origin", w.Code)
	}
	if w := storeRequest(a, http.MethodDelete, "", false); w.Code != http.StatusForbidden {
		t.Fatal("delete without origin", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, a.origin+"/api/servers", nil)
	w := httptest.NewRecorder()
	a.authorized(a.servers)(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("get without token", w.Code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unauthorised write")
	}
}

func TestServerStoreRejectsTamperedOrExposedFile(t *testing.T) {
	a, path := storeApp(t)
	storeRequest(a, http.MethodPut, `{"version":1,"profiles":[{"name":"A","config":"x"}],"selected":0}`, true)
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append([]byte("XXXXXXXX"), raw[8:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := storeRequest(a, http.MethodGet, "", false); w.Code != http.StatusConflict {
		t.Fatal("tampered magic accepted", w.Code)
	}
	if runtime.GOOS != "windows" {
		os.WriteFile(path, raw, 0o600)
		os.Chmod(path, 0o644)
		if w := storeRequest(a, http.MethodGet, "", false); w.Code != http.StatusConflict {
			t.Fatal("world-readable store accepted", w.Code)
		}
	}
}

func TestServerStoreDoesNotOverwriteUnreadableData(t *testing.T) {
	a, path := storeApp(t)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	original := []byte("unreadable previous store")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	w := storeRequest(a, http.MethodPut, `{"version":1,"profiles":[{"name":"A","config":"x"}],"selected":0}`, true)
	if w.Code == 200 {
		t.Fatal("overwrote unreadable collection")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(original) {
		t.Fatal("original collection changed", err)
	}
}
func TestServerStoreRejectsUnsafeDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode check")
	}
	a, path := storeApp(t)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if w := storeRequest(a, http.MethodPut, `{"version":1,"profiles":[{"name":"A","config":"x"}],"selected":0}`, true); w.Code == 200 {
		t.Fatal("unsafe directory accepted")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("wrote into unsafe directory")
	}
}

func TestServerStoreStrictSchemaPreservesExistingCollection(t *testing.T) {
	a, path := storeApp(t)
	valid := `{"version":1,"profiles":[{"name":"Home","config":"fixture"}],"selected":0}`
	if w := storeRequest(a, http.MethodPut, valid, true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"version":1,"version":1,"profiles":[],"selected":-1}`,
		`{"Version":1,"profiles":[],"selected":-1}`,
		`{"version":1,"profiles":[{"name":"A","config":"x"}]}`,
		`{"version":1,"profiles":[{"name":"A","config":"x"}],"selected":null}`,
		`{"version":1,"profiles":[{"name":"A","name":"B","config":"x"}],"selected":0}`,
		`{"version":1,"profiles":[{"name":"A","Config":"x"}],"selected":0}`,
		`{"version":1,"profiles":[{"name":"A","config":null}],"selected":0}`,
		`{"version":1,"profiles":[{"name":"A","config":"` + string([]byte{0xff}) + `"}],"selected":0}`,
	} {
		if w := storeRequest(a, http.MethodPut, body, true); w.Code != http.StatusBadRequest {
			t.Fatal("invalid fixture accepted", w.Code)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != string(original) {
			t.Fatal("saved profile changed", err)
		}
	}
}

func TestServerStoreForgetRejectsDirectory(t *testing.T) {
	a, path := storeApp(t)
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if w := storeRequest(a, http.MethodDelete, "", true); w.Code == 200 {
		t.Fatal("directory accepted")
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatal("directory not preserved", err)
	}
}

func TestServerStoreForgetAllowsCorruptPrivateFile(t *testing.T) {
	a, path := storeApp(t)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("invalid fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if w := storeRequest(a, http.MethodDelete, "", true); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("store not removed", err)
	}
}
