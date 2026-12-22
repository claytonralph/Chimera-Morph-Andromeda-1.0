# Chimera release verifier

Standalone module `chimera.dev/releaseverify`, using only the Go standard library, licensed under Apache-2.0. `chimera verify-release` uses it to check a downloaded release offline. No production trust keys, network access, update execution, persistent state or platform-specific code.

## Protocol candidate v1

A manifest is the exact compact UTF-8 JSON produced by `EncodeManifest`, with fields in Go struct order, decimal integers, ASCII tokens, lowercase hexadecimal SHA-256, and no extra whitespace. Duplicate, unknown, missing, reordered or alternate representations are rejected. The artifact array order is signed. Sign the byte sequence returned by `SigningMessage` (ASCII `Chimera release manifest v1` followed by NUL, followed by canonical JSON) with standard Ed25519, not Ed25519ph. Each detached signature is a key ID and the raw 64-byte signature. Transport encoding for signatures is deliberately outside this module; the eventual parser must bound sizes and reject ambiguous input. Version is a display label; only the unsigned integer sequence controls ordering. The protocol is a candidate pending independent review, not a released compatibility promise.

The manifest is scoped to an exact product and update channel. Timestamps are positive Unix seconds; issuance is inclusive, expiry exclusive. Every artifact has an exact name, OS, architecture, positive size and SHA-256. Names are ASCII labels (not paths); Windows reserved device names, final destination path safety and all installation filesystem rules are the installer adapter's responsibility. The module checks case-insensitive duplicate artifact names within a platform. Limits: 256 KiB manifest, 256 artifacts, 32 signatures/keys and 16 GiB per artifact. These are proposed bounds for review. The schema version is fixed at 1.

## Application sequence

1. Load a protected trust policy with product/channel, distinct authentic Ed25519 public keys, threshold, maximum manifest lifetime, trusted current time and a trusted persistent high-water release sequence. Bootstrap trust outside the update server; never accept keys, threshold, clock or floor from an untrusted manifest or download.
2. Call `Verify(rawManifest, signatures, policy)`. All supplied signatures must be valid, distinct and trusted, and at least threshold must pass. Failure returns an unusable zero `Verified`. Inputs (including map and slices) must not be concurrently mutated. Key provisioning must validate generated key material and secure its origin. No key generation or rotation mechanism is supplied.
3. Select an artifact using an application-controlled exact name, OS and architecture, and stage the corresponding bytes in a protected immutable location. Call `VerifyArtifact` over the staged bytes. It streams at most signed size + 1 bytes, and rejects length or digest mismatch and read failures. The caller must enforce IO deadlines and cancellation, and control the reader. A matching digest does not authorize archive extraction, execution or installation.
4. Reverify original manifest and signatures against fresh trusted policy immediately before committing. Serialize commits and atomically maintain a durable monotonic high-water mark with the installation transaction. Never install a different file from the verified bytes. Do not treat a cached `Verified` as current authorization. An installer must address crash recovery and explicitly authorized rollback separately without lowering the update high-water mark.

`Policy.Floor` is externally supplied; this package rejects sequences <= floor, but does not detect rollback of the trusted floor itself, enforce atomic updates, prevent freeze attacks within the validity window, or protect against clock rollback, compromised signing keys or a compromised update client. It is not a full TUF implementation. Cross-channel transitions, trust-root updates/revocation, recovery from lost keys, release-key custody and signing procedure require an independently reviewed design. Ed25519 here authenticates releases; it is not a post-quantum update signature claim and does not change Chimera's VPN PQ policy.

## Reproduction

Use pinned Go 1.27.3. From this module with `GOWORK=off GOPROXY=off GOTOOLCHAIN=local`, run:

```
go test -race -count=5 -json .
go vet .
GOOS=windows GOARCH=amd64 go vet .
GOOS=windows GOARCH=amd64 go test -c -o /tmp/releaseverify-windows.test.exe .
go test -run='^$' -fuzz=FuzzDecode -fuzztime=5s -parallel=4
```

All private keys in the tests are publicly predictable test fixtures. Never use them for real releases. Do not add a production key to this repository.
