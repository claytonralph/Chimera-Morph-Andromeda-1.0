module chimera.dev/tlsbridge

go 1.27

require (
	chimera.dev/door v0.0.0
	chimera.dev/winsecret v0.0.0
	github.com/refraction-networking/utls v1.8.2
)

require (
	github.com/andybalholm/brotli v1.2.7 // indirect
	github.com/klauspost/compress v1.20.2 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace chimera.dev/winsecret => ../winsecret

replace chimera.dev/door => ../door
