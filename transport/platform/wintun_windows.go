// SPDX-License-Identifier: Apache-2.0

package platform

// Native platform binding to the documented Wintun DLL API. No upstream Go
// backend or Wintun source is embedded. The signed DLL must be installed and
// independently verified by the trusted installation owner.
import ()

// WintunInstallation identifies an independently authenticated native DLL in
// an administrator-owned, non-worker-writable installation directory. The
// expected digest is trusted installer metadata, not worker-provided data.
type WintunInstallation struct {
	DLL    string
	SHA256 [32]byte
}
