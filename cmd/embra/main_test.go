package main

import (
	"net/http"
	"testing"
	"time"

	"embra/internal/ebpf"
	"embra/internal/scoring"
)

func TestEnvEnabled(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"1", true}, {"true", true}, {"TRUE", true}, {" on ", true},
		{"yes", true}, {"0", false}, {"false", false}, {"", false}, {"enabled", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			t.Setenv("EMBRA_TEST_BOOL", tt.value)
			if got := envEnabled("EMBRA_TEST_BOOL"); got != tt.want {
				t.Fatalf("envEnabled(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestScoringConfigFromEnv(t *testing.T) {
	t.Setenv("EMBRA_SCORING", "active")
	t.Setenv("EMBRA_SCORING_HEALTH_WINDOW", "90s")
	t.Setenv("EMBRA_SCORING_MAX_FP_MISMATCH_RATE", "0.005")
	cfg, err := scoringConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Requested != scoring.ModeActive || cfg.HealthWindow != 90*time.Second || cfg.MaxFPMismatchRate != 0.005 {
		t.Fatalf("scoring env config yanlış: %+v", cfg)
	}
}

func TestScoringConfigInvalidFallsBackToShadow(t *testing.T) {
	tests := []struct{ key, value string }{
		{"EMBRA_SCORING", "on"},
		{"EMBRA_SCORING_HEALTH_WINDOW", "0s"},
		{"EMBRA_SCORING_MAX_FP_MISMATCH_RATE", "1.5"},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			t.Setenv("EMBRA_SCORING", "")
			t.Setenv("EMBRA_SCORING_HEALTH_WINDOW", "")
			t.Setenv("EMBRA_SCORING_MAX_FP_MISMATCH_RATE", "")
			t.Setenv(tt.key, tt.value)
			cfg, err := scoringConfigFromEnv()
			if err == nil || cfg.Requested != scoring.ModeShadow {
				t.Fatalf("geçersiz config güvenli shadow'a düşmedi: cfg=%+v err=%v", cfg, err)
			}
		})
	}
}

func TestRequiredProbesHealthy(t *testing.T) {
	if !requiredProbesHealthy([]ebpf.ProbeStatus{{Required: true, Attached: true}, {Attached: false}}) {
		t.Fatal("opsiyonel probe active gate'i kapattı")
	}
	if requiredProbesHealthy([]ebpf.ProbeStatus{{Required: true, Attached: false}}) {
		t.Fatal("eksik zorunlu probe active gate'ten geçti")
	}
}

func TestFindBaseHonorsEnvironment(t *testing.T) {
	t.Setenv("EMBRA_HOME", "/tmp/embra-test-home")
	if got := findBase(); got != "/tmp/embra-test-home" {
		t.Fatalf("findBase = %q", got)
	}
}

func TestHTTPServerTimeouts(t *testing.T) {
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	srv := newHTTPServer("127.0.0.1:0", h)
	if srv.Addr != "127.0.0.1:0" || srv.Handler == nil {
		t.Fatalf("sunucu adres/handler hatalı: %+v", srv)
	}
	if srv.ReadHeaderTimeout != 5*time.Second || srv.ReadTimeout != 15*time.Second ||
		srv.WriteTimeout != 90*time.Second || srv.IdleTimeout != 60*time.Second {
		t.Fatalf("HTTP timeout'ları beklenmedik: header=%s read=%s write=%s idle=%s",
			srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
}
