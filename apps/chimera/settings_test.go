// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func settingsRequest(a *appServer, method, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, a.origin+"/api/settings", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set("Origin", a.origin)
	w := httptest.NewRecorder()
	a.authorized(a.settings)(w, r)
	return w
}

func TestSettingsKeepWhatWasChosen(t *testing.T) {
	a, _ := storeApp(t)
	hiding, auto := []string{}, false
	a.setHiding = func(mode string) error { hiding = append(hiding, mode); return nil }
	a.autostartState = func() bool { return auto }
	a.autostartSet = func(on bool) error { auto = on; return nil }
	if w := settingsRequest(a, http.MethodGet, ""); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"hiding":"off","auto_connect":false,"backup":false,"block_ads":false,"second_server":"","autostart":false}` {
		t.Fatal("defaults", w.Code, w.Body.String())
	}
	for _, body := range []string{`{"hiding":"strong"}`, `{"auto_connect":true}`, `{"autostart":true}`} {
		if w := settingsRequest(a, http.MethodPost, body); w.Code != 200 {
			t.Fatal(body, w.Code, w.Body.String())
		}
	}
	if w := settingsRequest(a, http.MethodGet, ""); strings.TrimSpace(w.Body.String()) != `{"hiding":"strong","auto_connect":true,"backup":false,"block_ads":false,"second_server":"","autostart":true}` {
		t.Fatal("a change touched another setting", w.Body.String())
	}
	if len(hiding) != 1 || hiding[0] != "strong" || !auto {
		t.Fatal("not applied", hiding, auto)
	}
	for _, body := range []string{``, `{`, `[]`, `{"hiding":"invisible"}`, `{"autostart":"yes"}`, strings.Repeat(" ", settingsMaxBytes+1)} {
		if w := settingsRequest(a, http.MethodPost, body); w.Code != 400 {
			t.Fatalf("%.20q gave %d", body, w.Code)
		}
	}
	if w := settingsRequest(a, http.MethodPut, `{}`); w.Code != 405 {
		t.Fatal("put", w.Code)
	}
}

func TestSettingsSayWhyAutostartFailed(t *testing.T) {
	a, _ := storeApp(t)
	a.autostartState = func() bool { return false }
	a.autostartSet = func(bool) error { return errors.New("install Chimera first") }
	if w := settingsRequest(a, http.MethodPost, `{"autostart":true}`); w.Code != 409 || !strings.Contains(w.Body.String(), "install Chimera first") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestDamagedSettingsDoNotStopTheApp(t *testing.T) {
	a, _ := storeApp(t)
	if err := a.saveSettings(appSettings{Hiding: "light", AutoConnect: true}); err != nil {
		t.Fatal(err)
	}
	if s := a.loadSettings(); s.Hiding != "light" || !s.AutoConnect {
		t.Fatal("not stored", s)
	}
	for _, bad := range []string{"", "nonsense", `{"hiding":"x","auto_connect":true}`} {
		if err := os.WriteFile(a.settingsPath(), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if s := a.loadSettings(); s != (appSettings{Hiding: "off"}) {
			t.Fatalf("%q gave %+v", bad, s)
		}
	}
}
