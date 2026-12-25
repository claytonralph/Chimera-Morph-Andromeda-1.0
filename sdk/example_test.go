// SPDX-License-Identifier: Apache-2.0

package chimera_test

import (
	"fmt"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/controller/autopilot"
)

// A network lets nothing through on direct UDP. Autopilot is told what the
// tunnel looks like every two seconds and says what to do about it.
func Example() {
	brain, err := autopilot.New([]string{"direct", "quic", "tls"}, autopilot.Defaults(), nil, "")
	if err != nil {
		panic(err)
	}
	now := time.Now()
	fmt.Println("start on", brain.Start(now).To)
	brain.Activated(now)
	for {
		now = now.Add(2 * time.Second)
		d := brain.Observe(autopilot.Observation{Now: now, TransportUp: true})
		if d.Switch {
			fmt.Println("nothing arrives: trying", len(d.Race), "other transports at once")
			break
		}
	}
	// Output:
	// start on direct
	// nothing arrives: trying 2 other transports at once
}
