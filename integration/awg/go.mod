module chimera.dev/awgadapter

go 1.27.3

require (
	chimera.dev/awgadapter/configcompat v0.0.0
	chimera.dev/configengine v0.8.259-dev.1
	chimera.dev/contracts v0.8.259-dev.1
	chimera.dev/controller v0.0.0
	chimera.dev/coreruntime v0.0.0
	chimera.dev/dataplaneengine v0.8.259-dev.1
	chimera.dev/devicepolicy v0.8.259-dev.1
	chimera.dev/door v0.0.0
	chimera.dev/mobilityengine v0.8.259-dev.1
	chimera.dev/morphengine v0.8.274-dev.1
	chimera.dev/peerstate v0.8.259-dev.1
	chimera.dev/platform v0.0.0
	chimera.dev/pq v0.0.0
	chimera.dev/quicbridge v0.0.0
	chimera.dev/tlsbridge v0.0.0
	chimera.dev/transportcontrol v0.8.259-dev.1
	chimera.dev/winsecret v0.8.259-dev.1
	chimera.dev/winstartup v0.0.0
	github.com/amnezia-vpn/amneziawg-go/v3 v3.1.20261116
	golang.org/x/net v0.64.0
	golang.org/x/sys v0.47.0
)

replace chimera.dev/coreruntime => ../../chimera-core/coreruntime

replace chimera.dev/controller => ../../chimera-core/controller
