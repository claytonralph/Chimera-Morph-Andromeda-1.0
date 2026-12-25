// SPDX-License-Identifier: Apache-2.0

// Package chimera is the root of the Chimera Morph Andromeda SDK: the
// reusable parts of the Chimera VPN as one Go module.
//
// The packages people usually start with:
//
//   - controller/autopilot decides which transport to use and when to move,
//     from one observation per tick. It does no networking of its own.
//   - controller/intelligence reads what kind of blocking a network applies.
//   - pq renews keys with ML-KEM-768 and X25519 combined.
//   - configengine/profile parses and checks VPN profiles and makes key pairs.
//   - tlsbridge carries packets over TLS on TCP.
//   - morphengine/morph chooses padding and timing.
//   - netguard renders the Linux kill switch; platform holds the Windows one.
//
// This module does not contain the VPN backend (AmneziaWG) or the QUIC
// transport. Both need dependencies that are patched at build time, which
// `go get` cannot deliver. The complete source is at
// https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0.
//
// The software is experimental and has had no independent security review.
package chimera
