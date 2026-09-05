package api

import (
	"sync"
	"time"
)

const telemetryHealthWindow = 60 * time.Second

// telemetryCounters mirrors the monotonic loss/error counters exposed by the
// collectors and bus. The top-level health response keeps the raw totals for
// compatibility; this type also powers startup/steady-state accounting.
type telemetryCounters struct {
	DroppedDeliveries uint64 `json:"dropped_deliveries"`
	ReadErrors        uint64 `json:"read_errors"`
	DecodeErrors      uint64 `json:"decode_errors"`
	RingbufDrops      uint64 `json:"ringbuf_drops"`
}

type telemetryReport struct {
	Status          string            `json:"status"`
	Startup         telemetryCounters `json:"startup"`
	Steady          telemetryCounters `json:"steady"`
	Delta           telemetryCounters `json:"delta"`
	WindowSeconds   int64             `json:"window_seconds"`
	WindowStartedAt time.Time         `json:"window_started_at"`
	ObservedAt      time.Time         `json:"observed_at"`
	LastLossAt      *time.Time        `json:"last_loss_at,omitempty"`
	CounterResets   uint64            `json:"counter_resets"`
}

// telemetryTracker separates counters already present when the HTTP health
// surface becomes ready (startup) from increases observed afterwards (steady).
// A new loss keeps telemetry degraded for a bounded rolling window; historical
// totals remain visible without poisoning health forever.
type telemetryTracker struct {
	mu sync.Mutex

	now    func() time.Time
	window time.Duration

	startup       telemetryCounters
	last          telemetryCounters
	steady        telemetryCounters
	lastObserved  time.Time
	lastLoss      time.Time
	counterResets uint64
}

func newTelemetryTracker(initial telemetryCounters, window time.Duration, now func() time.Time) *telemetryTracker {
	if window <= 0 {
		window = telemetryHealthWindow
	}
	if now == nil {
		now = time.Now
	}
	started := now()
	return &telemetryTracker{
		now: now, window: window, startup: initial, last: initial, lastObserved: started,
	}
}

func (t *telemetryTracker) Observe(current telemetryCounters) telemetryReport {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	delta, reset := telemetryDelta(t.last, current)
	t.steady = addTelemetry(t.steady, delta)
	if reset {
		t.counterResets++
	}
	if reset || hasTelemetryLoss(delta) {
		t.lastLoss = now
	}

	report := telemetryReport{
		Status:          "ok",
		Startup:         t.startup,
		Steady:          t.steady,
		Delta:           delta,
		WindowSeconds:   int64(t.window / time.Second),
		WindowStartedAt: t.lastObserved,
		ObservedAt:      now,
		CounterResets:   t.counterResets,
	}
	if !t.lastLoss.IsZero() {
		lastLoss := t.lastLoss
		report.LastLossAt = &lastLoss
		if now.Sub(t.lastLoss) < t.window {
			report.Status = "degraded"
		}
	}

	t.last = current
	t.lastObserved = now
	return report
}

// telemetryDelta returns positive increases and separately reports a counter
// regression. After a reset, the current value becomes the new baseline; it is
// not misreported as that many fresh losses.
func telemetryDelta(previous, current telemetryCounters) (telemetryCounters, bool) {
	var delta telemetryCounters
	reset := false
	delta.DroppedDeliveries, reset = counterDelta(previous.DroppedDeliveries, current.DroppedDeliveries, reset)
	delta.ReadErrors, reset = counterDelta(previous.ReadErrors, current.ReadErrors, reset)
	delta.DecodeErrors, reset = counterDelta(previous.DecodeErrors, current.DecodeErrors, reset)
	delta.RingbufDrops, reset = counterDelta(previous.RingbufDrops, current.RingbufDrops, reset)
	return delta, reset
}

func counterDelta(previous, current uint64, reset bool) (uint64, bool) {
	if current < previous {
		return 0, true
	}
	return current - previous, reset
}

func addTelemetry(a, b telemetryCounters) telemetryCounters {
	return telemetryCounters{
		DroppedDeliveries: a.DroppedDeliveries + b.DroppedDeliveries,
		ReadErrors:        a.ReadErrors + b.ReadErrors,
		DecodeErrors:      a.DecodeErrors + b.DecodeErrors,
		RingbufDrops:      a.RingbufDrops + b.RingbufDrops,
	}
}

func hasTelemetryLoss(c telemetryCounters) bool {
	return c.DroppedDeliveries > 0 || c.ReadErrors > 0 || c.DecodeErrors > 0 || c.RingbufDrops > 0
}
