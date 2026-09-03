package scoring

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"time"
)

type Mode string

const (
	ModeShadow Mode = "shadow"
	ModeActive Mode = "active"
)

type State string

const (
	StateShadow   State = "shadow"
	StateWarming  State = "warming"
	StateActive   State = "active"
	StateFallback State = "fallback"
)

const defaultHealthWindow = 60 * time.Second

type ModeConfig struct {
	Requested         Mode
	HealthWindow      time.Duration
	MaxFPMismatchRate float64
	Now               func() time.Time
}

// HealthSnapshot is deliberately independent from collectors/API packages so
// main can feed the controller without creating package cycles.
type HealthSnapshot struct {
	RequiredProbesHealthy bool
	NoveltyStatus         string
	NoveltyPersisted      bool
	DroppedDeliveries     uint64
	ReadErrors            uint64
	DecodeErrors          uint64
	RingbufDrops          uint64
	FingerprintTotal      uint64
	FingerprintMismatch   uint64
}

type ModeStatus struct {
	Requested              Mode      `json:"requested"`
	Effective              Mode      `json:"effective"`
	State                  State     `json:"state"`
	Reason                 string    `json:"reason,omitempty"`
	Since                  time.Time `json:"since"`
	HealthWindowSeconds    int64     `json:"health_window_seconds"`
	WarmupRemainingSeconds int64     `json:"warmup_remaining_seconds,omitempty"`
	MaxFPMismatchRate      float64   `json:"max_fp_mismatch_rate"`
	FallbackLatched        bool      `json:"fallback_latched"`
}

type ModeController struct {
	mu sync.RWMutex

	requested    Mode
	effective    Mode
	state        State
	reason       string
	since        time.Time
	warmStarted  time.Time
	healthWindow time.Duration
	maxMismatch  float64
	now          func() time.Time
	fallback     bool
	last         HealthSnapshot
	haveLast     bool
}

func ParseMode(value string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", string(ModeShadow):
		return ModeShadow, nil
	case string(ModeActive):
		return ModeActive, nil
	default:
		return ModeShadow, errors.New("EMBRA_SCORING shadow veya active olmalı")
	}
}

func NewModeController(cfg ModeConfig) *ModeController {
	if cfg.Requested != ModeActive {
		cfg.Requested = ModeShadow
	}
	if cfg.HealthWindow <= 0 {
		cfg.HealthWindow = defaultHealthWindow
	}
	if cfg.MaxFPMismatchRate < 0 {
		cfg.MaxFPMismatchRate = 0
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	now := cfg.Now()
	c := &ModeController{
		requested: cfg.Requested, effective: ModeShadow, state: StateShadow,
		since: now, healthWindow: cfg.HealthWindow,
		maxMismatch: cfg.MaxFPMismatchRate, now: cfg.Now,
	}
	if cfg.Requested == ModeActive {
		c.state = StateWarming
	}
	return c
}

func (c *ModeController) Active() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.effective == ModeActive
}

func (c *ModeController) Status() ModeStatus {
	if c == nil {
		return ModeStatus{Requested: ModeShadow, Effective: ModeShadow, State: StateShadow}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	status := ModeStatus{
		Requested: c.requested, Effective: c.effective, State: c.state,
		Reason: c.reason, Since: c.since,
		HealthWindowSeconds: int64(c.healthWindow / time.Second),
		MaxFPMismatchRate:   c.maxMismatch, FallbackLatched: c.fallback,
	}
	if c.state == StateWarming {
		remaining := c.healthWindow
		if !c.warmStarted.IsZero() {
			remaining -= c.now().Sub(c.warmStarted)
		}
		if remaining > 0 {
			status.WarmupRemainingSeconds = int64(math.Ceil(remaining.Seconds()))
		}
	}
	return status
}

// Observe advances the activation gate. Any integrity failure latches fallback
// for the rest of the process lifetime; a later healthy sample cannot re-arm
// active scoring silently.
func (c *ModeController) Observe(snapshot HealthSnapshot) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.requested != ModeActive || c.fallback {
		return
	}
	if reason := c.unhealthyReason(snapshot); reason != "" {
		c.fallbackLocked(reason)
		return
	}
	if c.haveLast && countersRegressed(c.last, snapshot) {
		c.fallbackLocked("telemetry_counter_reset")
		return
	}
	if !c.haveLast {
		c.last = snapshot
		c.haveLast = true
		c.warmStarted = c.now()
		c.since = c.warmStarted
		return
	}
	c.last = snapshot
	if c.state == StateWarming && c.now().Sub(c.warmStarted) >= c.healthWindow {
		c.effective = ModeActive
		c.state = StateActive
		c.reason = ""
		c.since = c.now()
	}
}

func (c *ModeController) unhealthyReason(s HealthSnapshot) string {
	if !s.RequiredProbesHealthy {
		return "required_probe_missing"
	}
	if s.NoveltyStatus != "ok" {
		status := strings.TrimSpace(s.NoveltyStatus)
		if status == "" {
			status = "unknown"
		}
		return "novelty_store_" + status
	}
	if !s.NoveltyPersisted {
		return "novelty_not_persisted"
	}
	if s.DroppedDeliveries > 0 {
		return "bus_delivery_drop"
	}
	if s.ReadErrors > 0 {
		return "collector_read_error"
	}
	if s.DecodeErrors > 0 {
		return "collector_decode_error"
	}
	if s.RingbufDrops > 0 {
		return "kernel_ringbuf_drop"
	}
	if s.FingerprintTotal > 0 &&
		float64(s.FingerprintMismatch)/float64(s.FingerprintTotal) > c.maxMismatch {
		return "fp_mismatch_rate"
	}
	return ""
}

func (c *ModeController) fallbackLocked(reason string) {
	c.effective = ModeShadow
	c.state = StateFallback
	c.reason = reason
	c.since = c.now()
	c.fallback = true
}

func countersRegressed(previous, current HealthSnapshot) bool {
	return current.DroppedDeliveries < previous.DroppedDeliveries ||
		current.ReadErrors < previous.ReadErrors ||
		current.DecodeErrors < previous.DecodeErrors ||
		current.RingbufDrops < previous.RingbufDrops ||
		current.FingerprintTotal < previous.FingerprintTotal ||
		current.FingerprintMismatch < previous.FingerprintMismatch
}

func (c *ModeController) Run(ctx context.Context, interval time.Duration, snapshot func() HealthSnapshot) {
	if c == nil || snapshot == nil {
		return
	}
	if interval <= 0 {
		interval = time.Second
	}
	c.Observe(snapshot())
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.Observe(snapshot())
		}
	}
}
