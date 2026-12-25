# Post-quantum key renewal

Module `chimera.dev/pq`, Go standard library only (`crypto/mlkem`,
`crypto/ecdh`, `crypto/hkdf`, `crypto/hmac`). It never imports a VPN backend.

Every Chimera device has its own random 256-bit preshared key, which the
tunnel handshake mixes into every session. This module replaces that key
regularly with a hybrid key exchange that runs inside the established
tunnel:

    new key = HKDF-SHA256(ML-KEM-768 secret || X25519 secret,
                          salt = current key,
                          info = label || transcript hash)

An attacker has to break both ML-KEM-768 (FIPS 203) and X25519, and know
the current key, to learn the next one. Because the handshake mixes the
preshared key into every session, traffic recorded today stays protected
against a future quantum computer.

## Exchange

Four messages, one UDP datagram each, to the server's tunnel address
(`PQControl`, port 51831 in setup profiles):

| Message | Direction | Contents |
|---|---|---|
| hello | device → server | nonce, X25519 key, ML-KEM-768 encapsulation key, MAC |
| reply | server → device | nonce, X25519 key, ML-KEM ciphertext, server confirm, MAC |
| confirm | device → server | nonce, device confirm |
| ack | server → device | nonce, proof the server installed the key |

The MACs bind each message to the key being replaced; the confirms bind
both sides to the new key and the whole transcript. The server installs
the new key on a valid confirm, the device on the ack. Messages are
retransmitted, and repeated messages get identical answers.

## When something goes wrong

Each side keeps three keys: the profile key, the newest agreed key and the
one before it (`Keyring`), stored privately across restarts.

- A lost ack: the device tries the new key anyway (the server has it).
- A lost confirm: the device's handshake with the new key fails within
  15 seconds and it returns to the previous key.
- A device that lost its stored keys (a reinstall): after about three
  minutes without a handshake the server tries its earlier keys in turn
  until the device's handshake completes.

## Timing

First renewal 10 seconds into a session, then every 20 minutes
(`DefaultTiming`).

Run `go test -race ./...` from this directory; the tests drive a device and
a server against a model of the tunnel handshake through lost messages and
lost keys.
