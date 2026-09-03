package scoring

import (
	"context"
	"testing"
	"time"
)

func healthySnapshot() HealthSnapshot {
	return HealthSnapshot{
		RequiredProbesHealthy: true,
		NoveltyStatus:         "ok",
		NoveltyPersisted:      true,
		FingerprintTotal:      100,
	}
}

func TestParseMode(t *testing.T) {
	for input, want := range map[string]Mode{"": ModeShadow, "shadow": ModeShadow, " ACTIVE ": ModeActive} {
		got, err := ParseMode(input)
		if err != nil || got != want {
			t.Fatalf("ParseMode(%q)=(%q,%v), want=%q", input, got, err, want)
		}
	}
	if _, err := ParseMode("on"); err == nil {
		t.Fatal("geçersiz mode kabul edildi")
	}
}

func TestActiveWarmsThenActivates(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	c := NewModeController(ModeConfig{
		Requested: ModeActive, HealthWindow: time.Minute, Now: clock.Now,
	})
	c.Observe(healthySnapshot())
	if got := c.Status(); got.State != StateWarming || got.Effective != ModeShadow || got.WarmupRemainingSeconds != 60 {
		t.Fatalf("ilk active durumu warming/shadow değil: %+v", got)
	}
	clock.Add(59 * time.Second)
	c.Observe(healthySnapshot())
	if c.Active() {
		t.Fatal("sağlık penceresi dolmadan active oldu")
	}
	clock.Add(time.Second)
	c.Observe(healthySnapshot())
	if got := c.Status(); !c.Active() || got.State != StateActive || got.Effective != ModeActive {
		t.Fatalf("temiz pencere active olmadı: %+v", got)
	}
}

func TestIntegrityFailuresLatchFallback(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*HealthSnapshot)
		reason string
	}{
		{"probe", func(s *HealthSnapshot) { s.RequiredProbesHealthy = false }, "required_probe_missing"},
		{"store", func(s *HealthSnapshot) { s.NoveltyStatus = "error" }, "novelty_store_error"},
		{"persistence", func(s *HealthSnapshot) { s.NoveltyPersisted = false }, "novelty_not_persisted"},
		{"bus", func(s *HealthSnapshot) { s.DroppedDeliveries = 1 }, "bus_delivery_drop"},
		{"read", func(s *HealthSnapshot) { s.ReadErrors = 1 }, "collector_read_error"},
		{"decode", func(s *HealthSnapshot) { s.DecodeErrors = 1 }, "collector_decode_error"},
		{"ring", func(s *HealthSnapshot) { s.RingbufDrops = 1 }, "kernel_ringbuf_drop"},
		{"mismatch", func(s *HealthSnapshot) { s.FingerprintMismatch = 1 }, "fp_mismatch_rate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &testClock{now: time.Unix(1_800_000_000, 0)}
			c := NewModeController(ModeConfig{Requested: ModeActive, HealthWindow: time.Second, Now: clock.Now})
			snapshot := healthySnapshot()
			c.Observe(snapshot)
			clock.Add(time.Second)
			c.Observe(snapshot)
			if !c.Active() {
				t.Fatal("test active önkoşulu kurulamadı")
			}
			tt.mutate(&snapshot)
			c.Observe(snapshot)
			got := c.Status()
			if got.State != StateFallback || got.Effective != ModeShadow || got.Reason != tt.reason || !got.FallbackLatched {
				t.Fatalf("fallback yanlış: %+v", got)
			}
			// Sağlık düzelse bile oturum içinde yeniden active olamaz.
			clock.Add(time.Hour)
			c.Observe(healthySnapshot())
			if c.Active() || c.Status().State != StateFallback {
				t.Fatal("fallback latch sağlıklı örnekle açıldı")
			}
		})
	}
}

func TestMismatchThresholdAndCounterReset(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	c := NewModeController(ModeConfig{
		Requested: ModeActive, HealthWindow: time.Second,
		MaxFPMismatchRate: 0.02, Now: clock.Now,
	})
	snapshot := healthySnapshot()
	snapshot.FingerprintMismatch = 1 // %1, izinli
	c.Observe(snapshot)
	clock.Add(time.Second)
	c.Observe(snapshot)
	if !c.Active() {
		t.Fatalf("eşik altı mismatch active'i engelledi: %+v", c.Status())
	}
	snapshot.FingerprintTotal = 99
	c.Observe(snapshot)
	if got := c.Status(); got.Reason != "telemetry_counter_reset" {
		t.Fatalf("counter reset fallback olmadı: %+v", got)
	}
}

func TestShadowNeverActivates(t *testing.T) {
	c := NewModeController(ModeConfig{Requested: ModeShadow})
	c.Observe(healthySnapshot())
	if got := c.Status(); got.State != StateShadow || got.Effective != ModeShadow || c.Active() {
		t.Fatalf("shadow controller yanlış: %+v", got)
	}
}

func TestRunStopsWithContext(t *testing.T) {
	c := NewModeController(ModeConfig{Requested: ModeActive, HealthWindow: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx, time.Millisecond, healthySnapshot)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("controller context iptalinde durmadı")
	}
}
