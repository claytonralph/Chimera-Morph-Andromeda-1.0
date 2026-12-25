// SPDX-License-Identifier: Apache-2.0

package dataplaneengine

import (
	"testing"
	"time"

	"github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine"
	morph "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/morphengine/morph"
)

func researchConfig() *morph.DeviceConfig {
	c := &morph.DeviceConfig{}
	c.Enabled.Store(true)
	c.Adaptive.Store(true)
	c.V932LiveFusion.Store(true)
	c.V94LiveCognitive.Store(true)
	morphengine.PublishBundle(c, true)
	return c
}

func TestBioCoreResearchIsDispatchedFromAuthenticatedReceive(t *testing.T) {
	c := researchConfig()
	if !morphengine.Stages(c).Research {
		t.Fatal("research stages not admitted")
	}
	rt, err := NewPacketRuntime[string](c, false, false, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		rt.ObservePeerReceive("a", 1)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := rt.ResearchSnapshot(); s.Started > 0 && s.Active == 0 {
			if s.Completed == 0 && s.Rejected == 0 {
				t.Fatalf("research did not complete: %+v", s)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("research never ran: %+v", rt.ResearchSnapshot())
}

func TestResearchStaysOffWithoutTheBundle(t *testing.T) {
	c := researchConfig()
	c.V108Preflight.Store(false)
	rt, _ := NewPacketRuntime[string](c, false, false, func() bool { return true })
	rt.ObservePeerReceive("a", 5)
	time.Sleep(50 * time.Millisecond)
	if s := rt.ResearchSnapshot(); s.Started != 0 {
		t.Fatalf("research ran without admission: %+v", s)
	}
}

func TestResearchStopsWhenRuntimeCloses(t *testing.T) {
	open := true
	rt, _ := NewPacketRuntime[string](researchConfig(), false, false, func() bool { return open })
	open = false
	rt.ObservePeerReceive("a", 5)
	if s := rt.ResearchSnapshot(); s.Started != 0 {
		t.Fatal("research ran after close")
	}
}
