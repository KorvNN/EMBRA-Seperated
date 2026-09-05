package api

import (
	"testing"
	"time"
)

type healthTestClock struct{ now time.Time }

func (c *healthTestClock) Now() time.Time      { return c.now }
func (c *healthTestClock) Add(d time.Duration) { c.now = c.now.Add(d) }

func TestTelemetryTrackerStartupDeltaAndRecovery(t *testing.T) {
	clock := &healthTestClock{now: time.Unix(1_800_000_000, 0)}
	startup := telemetryCounters{DroppedDeliveries: 7, ReadErrors: 2, RingbufDrops: 11}
	tracker := newTelemetryTracker(startup, time.Minute, clock.Now)

	initial := tracker.Observe(startup)
	if initial.Status != "ok" || initial.Startup != startup || initial.Delta != (telemetryCounters{}) {
		t.Fatalf("startup örneği yanlış: %+v", initial)
	}

	clock.Add(time.Second)
	current := startup
	current.DroppedDeliveries++
	current.DecodeErrors = 2
	loss := tracker.Observe(current)
	wantDelta := telemetryCounters{DroppedDeliveries: 1, DecodeErrors: 2}
	if loss.Status != "degraded" || loss.Delta != wantDelta || loss.Steady != wantDelta || loss.LastLossAt == nil {
		t.Fatalf("steady kayıp raporu yanlış: %+v", loss)
	}

	clock.Add(time.Minute)
	if got := tracker.Observe(current); got.Status != "ok" || got.Delta != (telemetryCounters{}) || got.Steady != wantDelta {
		t.Fatalf("temiz rolling pencere sonrası recovery yanlış: %+v", got)
	}
}

func TestTelemetryTrackerCounterResetIsVisibleAndRebases(t *testing.T) {
	clock := &healthTestClock{now: time.Unix(1_800_000_000, 0)}
	tracker := newTelemetryTracker(telemetryCounters{ReadErrors: 5}, time.Minute, clock.Now)

	clock.Add(time.Second)
	reset := tracker.Observe(telemetryCounters{ReadErrors: 2})
	if reset.Status != "degraded" || reset.CounterResets != 1 || reset.Delta.ReadErrors != 0 {
		t.Fatalf("counter reset görünür/fail-safe değil: %+v", reset)
	}

	clock.Add(time.Second)
	after := tracker.Observe(telemetryCounters{ReadErrors: 3})
	if after.Delta.ReadErrors != 1 || after.Steady.ReadErrors != 1 || after.CounterResets != 1 {
		t.Fatalf("reset sonrası yeni baseline yanlış: %+v", after)
	}
}
