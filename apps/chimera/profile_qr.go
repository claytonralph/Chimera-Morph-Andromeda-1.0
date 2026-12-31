// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"strings"

	"chimera.dev/chimeraapp/internal/qr"
	profilecompat "chimera.dev/chimeraapp/offline/profileimport"
)

// A profile is too big for one QR code that a phone reads easily, so it is
// shown as several, one after the other, and the phone collects them in any
// order. Each says CHIMERA/number/how many/checksum of the whole/part.
const (
	// Bigger parts give finer codes, which the phone's reader misses more often.
	qrPrefix   = "CHIMERA/"
	qrPartSize = 240
	qrMaxParts = 40
	qrRounds   = 3 // each round shows the same codes in another pattern
)

var errQR = errors.New("these QR codes do not hold a Chimera profile")

func profileToQR(config string) ([]string, error) {
	var small bytes.Buffer
	w, err := flate.NewWriter(&small, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	_, err = w.Write([]byte(config))
	if err = errors.Join(err, w.Close()); err != nil {
		return nil, err
	}
	text := base64.RawURLEncoding.EncodeToString(small.Bytes())
	count := (len(text) + qrPartSize - 1) / qrPartSize
	if count == 0 || count > qrMaxParts {
		return nil, errors.New("this profile is too big for QR codes")
	}
	parts := make([]string, count)
	for i := range parts {
		part := text[i*qrPartSize : min((i+1)*qrPartSize, len(text))]
		parts[i] = fmt.Sprintf("%s%d/%d/%08x/%s", qrPrefix, i+1, count, crc32.ChecksumIEEE([]byte(config)), part)
	}
	return parts, nil
}

func profileFromQR(codes []string) (string, error) {
	if len(codes) == 1 && !strings.HasPrefix(codes[0], qrPrefix) {
		return strings.TrimSpace(codes[0]), nil // the profile itself, from another program
	}
	var parts []string
	var sum uint32
	for _, code := range codes {
		f := strings.Split(strings.TrimPrefix(code, qrPrefix), "/")
		if !strings.HasPrefix(code, qrPrefix) || len(f) != 4 {
			return "", errQR
		}
		var i, n int
		var s uint32
		if _, err := fmt.Sscanf(f[0]+" "+f[1]+" "+f[2], "%d %d %x", &i, &n, &s); err != nil || n < 1 || n > qrMaxParts || i < 1 || i > n {
			return "", errQR
		}
		if parts == nil {
			parts, sum = make([]string, n), s
		}
		if len(parts) != n || sum != s || parts[i-1] != "" && parts[i-1] != f[3] {
			return "", errors.New("these QR codes belong to different profiles")
		}
		parts[i-1] = f[3]
	}
	for _, p := range parts {
		if p == "" {
			return "", errors.New("some of the QR codes are missing")
		}
	}
	small, err := base64.RawURLEncoding.DecodeString(strings.Join(parts, ""))
	if err != nil {
		return "", errQR
	}
	config, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(small)), serverStoreMaxConfig+1))
	if err != nil || len(config) > serverStoreMaxConfig || crc32.ChecksumIEEE(config) != sum {
		return "", errQR
	}
	return string(config), nil
}

type qrPicture struct {
	Size int    `json:"size"`
	Path string `json:"path"`
}

// qrCodes draws the codes of a profile, or reads a profile from scanned ones.
func (a *appServer) qrCodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Config string   `json:"config"`
		Codes  []string `json:"codes"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, serverStoreMaxConfig*2))
	if err != nil || json.Unmarshal(raw, &req) != nil || (req.Config == "") == (len(req.Codes) == 0) || len(req.Codes) > qrMaxParts {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if req.Config != "" {
		texts, err := profileToQR(req.Config)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		pictures := make([]qrPicture, qrRounds*len(texts))
		for i := range pictures {
			c, err := qr.EncodeLook([]byte(texts[i%len(texts)]), i/len(texts))
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnprocessableEntity)
				return
			}
			pictures[i] = qrPicture{c.Size, c.SVGPath()}
		}
		writeJSON(w, map[string]any{"codes": pictures, "count": len(texts)})
		return
	}
	config, err := profileFromQR(req.Codes)
	if err == nil {
		if _, e := profilecompat.ParseConfig(config); e != nil {
			err = errQR
		}
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	writeJSON(w, map[string]string{"config": config})
}
