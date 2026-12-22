module chimera.dev/quicbridge

go 1.27

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/klauspost/compress v1.17.4 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/net v0.57.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	golang.org/x/text v0.40.0 // indirect
)

require (
	chimera.dev/door v0.0.0
	chimera.dev/winsecret v0.8.259-dev.1
	github.com/quic-go/quic-go v0.59.1
	github.com/refraction-networking/utls v1.8.2
)

replace chimera.dev/winsecret => ../winsecret

replace chimera.dev/door => ../door
