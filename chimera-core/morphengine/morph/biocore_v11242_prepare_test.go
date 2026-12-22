// SPDX-License-Identifier: Apache-2.0

package chimeramorph

import (
	"math"
	"testing"
)

func TestV11242PreparedObserverResourcesAreNotVisibleUntilCommit(t *testing.T) {
	sensor, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	a, err := sensor.PrepareConfigure(true)
	if err != nil {
		t.Fatal(err)
	}
	if sensor.Snapshot().Enabled {
		t.Fatal("prepare published sensor")
	}
	a.Abort()
	if sensor.Snapshot().Enabled {
		t.Fatal("abort published sensor")
	}
	a, err = sensor.PrepareConfigure(true)
	if err != nil {
		t.Fatal(err)
	}
	a.Commit()
	if !sensor.Snapshot().Enabled {
		t.Fatal("prepared sensor not committed")
	}
	survival, err := NewV102LiveSurvival()
	if err != nil {
		t.Fatal(err)
	}
	b, err := survival.PrepareConfigure(true)
	if err != nil {
		t.Fatal(err)
	}
	if survival.Read().Active {
		t.Fatal("prepare published survival")
	}
	b.Commit()
	if !survival.Read().Active {
		t.Fatal("prepared survival not committed")
	}
	memory, err := NewV103LiveMemory()
	if err != nil {
		t.Fatal(err)
	}
	c, err := memory.PrepareConfigure(true)
	if err != nil {
		t.Fatal(err)
	}
	if memory.Read().Active {
		t.Fatal("prepare published memory")
	}
	c.Commit()
	if !memory.Read().Active {
		t.Fatal("prepared memory not committed")
	}
}
func TestV11242PreparedObserverEpochExhaustionIsPrecommitError(t *testing.T) {
	s, err := NewV1010RuntimeSensor()
	if err != nil {
		t.Fatal(err)
	}
	s.epoch = math.MaxUint64
	if _, err = s.PrepareConfigure(true); err == nil {
		t.Fatal("epoch exhaustion not detected at prepare")
	}
	v, err := NewV103LiveMemory()
	if err != nil {
		t.Fatal(err)
	}
	v.revision = math.MaxUint64
	if _, err = v.PrepareConfigure(true); err == nil {
		t.Fatal("revision exhaustion not detected at prepare")
	}
}
