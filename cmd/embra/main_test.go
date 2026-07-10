package main

import (
	"net/http"
	"testing"
	"time"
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
