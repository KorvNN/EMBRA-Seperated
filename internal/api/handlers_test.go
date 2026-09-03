package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"embra/internal/bus"
	"embra/internal/ebpf"
	"embra/internal/event"
	"embra/internal/novelty"
	"embra/internal/respond"
	"embra/internal/scoring"
	"embra/internal/store"
	"embra/internal/threat"
)

type fakeStore struct {
	events      []event.Event
	queryErr    error
	lastFilter  store.Filter
	clearCount  int64
	clearErr    error
	clearCalled bool
}

func (s *fakeStore) Append(*event.Event) error { return nil }

func (s *fakeStore) Query(f store.Filter) ([]event.Event, error) {
	s.lastFilter = f
	return s.events, s.queryErr
}

func (s *fakeStore) Prune(time.Duration, int64) error { return nil }

func (s *fakeStore) ClearAlerts() (int64, error) {
	s.clearCalled = true
	return s.clearCount, s.clearErr
}

func (s *fakeStore) Close() error { return nil }

func serve(handler http.Handler, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeAction(t *testing.T, rec *httptest.ResponseRecorder) actionResponse {
	t.Helper()
	var got actionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("aksiyon cevabı JSON değil: %v (%q)", err, rec.Body.String())
	}
	return got
}

func TestHealthHandlerReportsBusDrops(t *testing.T) {
	b := bus.New()
	probes := []ebpf.ProbeStatus{{Group: "sched", Name: "exec", Required: true, Attached: true}}
	rec := serve(HealthHandler(b, probes, nil, nil, nil), http.MethodGet, "/api/health", "")
	var initial map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &initial); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || initial["status"] != "ok" || initial["dropped_deliveries"] != float64(0) {
		t.Fatalf("başlangıç health cevabı hatalı: status=%d body=%q", rec.Code, rec.Body.String())
	}
	for _, field := range []string{"probes", "read_errors", "decode_errors", "ringbuf_drops", "fingerprint", "novelty_store", "novelty", "scoring"} {
		if _, ok := initial[field]; !ok {
			t.Fatalf("yeni alan eksik: %s (%s)", field, rec.Body.String())
		}
	}

	// Buffer 1: ilk teslimat kuyruğa girer, ikincisi bloklamadan düşer.
	b.Subscribe(1)
	b.Publish(event.New(event.SourceEmbra, event.TypeProcessExec))
	b.Publish(event.New(event.SourceEmbra, event.TypeProcessExec))
	rec = serve(HealthHandler(b, probes, nil, nil, nil), http.MethodGet, "/api/health", "")
	var dropped map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &dropped); err != nil {
		t.Fatal(err)
	}
	if dropped["status"] != "degraded" || dropped["dropped_deliveries"] != float64(1) {
		t.Fatalf("drop health cevabına yansımadı: %q", rec.Body.String())
	}
}

type fakeStats struct{ reads, decodes uint64 }

func (s fakeStats) Stats() (uint64, uint64) { return s.reads, s.decodes }

type fakeFingerprintStats struct {
	fakeStats
	total, verified, mismatch, unverifiable, unknown, evictions uint64
}

func (s fakeFingerprintStats) FingerprintStats() (uint64, uint64, uint64, uint64, uint64, uint64) {
	return s.total, s.verified, s.mismatch, s.unverifiable, s.unknown, s.evictions
}

func TestHealthStatusTelemetrySignals(t *testing.T) {
	healthy := []ebpf.ProbeStatus{{Required: true, Attached: true}}
	tests := []struct {
		name                            string
		probes                          []ebpf.ProbeStatus
		dropped, reads, decode, ringbuf uint64
		want                            string
	}{
		{"sağlıklı", healthy, 0, 0, 0, 0, "ok"},
		{"zorunlu eksik", []ebpf.ProbeStatus{{Required: true}}, 0, 0, 0, 0, "degraded"},
		{"drop", healthy, 1, 0, 0, 0, "degraded"},
		{"okuma", healthy, 0, 1, 0, 0, "degraded"},
		{"decode", healthy, 0, 0, 1, 0, "degraded"},
		{"ring buffer drop", healthy, 0, 0, 0, 1, "degraded"},
		{"opsiyonel eksik", append(healthy, ebpf.ProbeStatus{Name: "optional"}), 0, 0, 0, 0, "ok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := healthStatus(tt.probes, tt.dropped, tt.reads, tt.decode, tt.ringbuf); got != tt.want {
				t.Fatalf("status=%q want=%q", got, tt.want)
			}
		})
	}
}

func TestHealthHandlerReportsFingerprintStats(t *testing.T) {
	stats := fakeFingerprintStats{
		fakeStats:    fakeStats{reads: 1, decodes: 2},
		total:        20,
		verified:     18,
		mismatch:     3,
		unverifiable: 4,
		unknown:      5,
		evictions:    6,
	}
	rec := serve(HealthHandler(bus.New(), nil, nil, nil, nil, stats), http.MethodGet, "/api/health", "")
	var got struct {
		Fingerprint fingerprintSummary `json:"fingerprint"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Fingerprint != (fingerprintSummary{Total: 20, Verified: 18, Mismatch: 3, Unverifiable: 4, Unknown: 5, Evictions: 6}) {
		t.Fatalf("fingerprint sayaçları yanlış: %+v", got.Fingerprint)
	}
}

func TestHealthHandlerReportsNoveltyFailure(t *testing.T) {
	noveltyStore := novelty.New(novelty.Config{})
	noveltyStore.SetError(errors.New("disk"))
	rec := serve(HealthHandler(bus.New(), nil, nil, noveltyStore, nil), http.MethodGet, "/api/health", "")
	var got struct {
		Status       string         `json:"status"`
		NoveltyStore string         `json:"novelty_store"`
		Novelty      novelty.Health `json:"novelty"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "degraded" || got.NoveltyStore != "error" || got.Novelty.Error == "" {
		t.Fatalf("novelty hatası health'e yansımadı: %+v", got)
	}
}

func TestHealthHandlerReportsScoringMode(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	mode := scoring.NewModeController(scoring.ModeConfig{
		Requested: scoring.ModeActive, HealthWindow: time.Second, Now: func() time.Time { return now },
	})
	healthy := scoring.HealthSnapshot{
		RequiredProbesHealthy: true, NoveltyStatus: "ok", NoveltyPersisted: true,
	}
	mode.Observe(healthy)
	now = now.Add(time.Second)
	mode.Observe(healthy)
	rec := serve(HealthHandler(bus.New(), nil, nil, nil, mode), http.MethodGet, "/api/health", "")
	var got struct {
		Scoring scoring.ModeStatus `json:"scoring"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Scoring.Requested != scoring.ModeActive || got.Scoring.Effective != scoring.ModeActive || got.Scoring.State != scoring.StateActive {
		t.Fatalf("scoring mode health'e yansımadı: %+v", got.Scoring)
	}
}

func TestHealthHandlerScoringFallbackIsDegraded(t *testing.T) {
	mode := scoring.NewModeController(scoring.ModeConfig{Requested: scoring.ModeActive})
	mode.Observe(scoring.HealthSnapshot{})
	rec := serve(HealthHandler(bus.New(), nil, nil, nil, mode), http.MethodGet, "/api/health", "")
	var got struct {
		Status  string             `json:"status"`
		Scoring scoring.ModeStatus `json:"scoring"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "degraded" || got.Scoring.State != scoring.StateFallback {
		t.Fatalf("scoring fallback health degraded değil: %+v", got)
	}
}

func TestNoveltyHandlersViewApproveAndReset(t *testing.T) {
	store := novelty.New(novelty.Config{})
	key := novelty.Key{Fingerprint: "1:2:3@4", Class: "file_open", Qualifier: "/etc/shadow"}
	store.Observe(novelty.Observation{Key: key, Generation: "10:1", Outcome: "failed"})

	rec := serve(NoveltyHandler(store), http.MethodGet, "/api/novelty", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("novelty GET status/header yanlış: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var view novelty.View
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Fingerprints) != 1 || len(view.Behaviors) != 1 || view.Behaviors[0].State != novelty.StateLearning {
		t.Fatalf("novelty view yanlış: %+v", view)
	}

	rec = serve(NoveltyApproveHandler(store), http.MethodPost, "/api/novelty/approve",
		`{"fp":"1:2:3@4","class":"file_open","qualifier":"*"}`)
	if got := decodeAction(t, rec); rec.Code != http.StatusBadRequest || got.Success {
		t.Fatalf("wildcard approve kabul edildi: status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = serve(NoveltyApproveHandler(store), http.MethodPost, "/api/novelty/approve",
		`{"fp":"1:2:3@4","class":"file_open","qualifier":"/etc/shadow"}`)
	if got := decodeAction(t, rec); rec.Code != http.StatusOK || !got.Success {
		t.Fatalf("exact approve başarısız: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if state := store.Lookup(key, true); state != novelty.StateNormal {
		t.Fatalf("API exact onayı uygulanmadı: %q", state)
	}
	rec = serve(NoveltyUnapproveHandler(store), http.MethodPost, "/api/novelty/unapprove",
		`{"fp":"1:2:3@4","class":"file_open","qualifier":"/etc/shadow"}`)
	if got := decodeAction(t, rec); rec.Code != http.StatusOK || !got.Success {
		t.Fatalf("exact unapprove başarısız: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if state := store.Lookup(key, true); state != novelty.StateNovel {
		t.Fatalf("API onay kaldırma uygulanmadı: %q", state)
	}

	rec = serve(NoveltyApproveHandler(store), http.MethodPost, "/api/novelty/approve", `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("boş approve status=%d", rec.Code)
	}

	store.SetError(errors.New("flush"))
	rec = serve(NoveltyApproveHandler(store), http.MethodPost, "/api/novelty/approve",
		`{"fp":"1:2:3@4","class":"file_open","qualifier":"/etc/shadow"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("hatalı store approve kabul etti: %d", rec.Code)
	}
	rec = serve(NoveltyResetHandler(store), http.MethodPost, "/api/novelty/reset", "")
	if got := decodeAction(t, rec); rec.Code != http.StatusOK || !got.Success {
		t.Fatalf("novelty reset başarısız: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if view := store.View(); len(view.Fingerprints) != 0 || len(view.Behaviors) != 0 || view.Health.Status != "ok" {
		t.Fatalf("reset store'u temizlemedi: %+v", view)
	}
}

func TestHealthHandlerListsOptionalFailureAndMonitorErrors(t *testing.T) {
	probes := []ebpf.ProbeStatus{
		{Name: "required", Required: true, Attached: true},
		{Name: "optional", Attached: false, Err: "yok"},
	}
	rec := serve(HealthHandler(bus.New(), probes, func() uint64 { return 4 }, nil, nil, fakeStats{reads: 2, decodes: 3}), http.MethodGet, "/api/health", "")
	var got struct {
		Status       string       `json:"status"`
		Probes       probeSummary `json:"probes"`
		ReadErrors   uint64       `json:"read_errors"`
		DecodeErrors uint64       `json:"decode_errors"`
		RingbufDrops uint64       `json:"ringbuf_drops"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "degraded" || got.ReadErrors != 2 || got.DecodeErrors != 3 || got.RingbufDrops != 4 {
		t.Fatalf("sayaçlar/status yanlış: %#v", got)
	}
	if got.Probes.Attached != 1 || got.Probes.Total != 2 || len(got.Probes.Failed) != 1 || got.Probes.Failed[0].Name != "optional" {
		t.Fatalf("opsiyonel eksiklik listelenmedi: %#v", got.Probes)
	}
}

func TestThreatLookupHandlerRequiresQuery(t *testing.T) {
	rec := serve(ThreatLookupHandler(threat.New()), http.MethodGet, "/api/threat/lookup", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["status"] != "error" {
		t.Fatalf("beklenmeyen cevap: %#v", got)
	}
}

func TestThreatLookupHandlerIPAndDomain(t *testing.T) {
	db := threat.New()
	db.Insert("203.0.113.7", threat.Entry{
		Status: threat.StatusMalicious,
		Note:   "test C2",
		Source: threat.SourceFeed,
	})
	db.ReplaceSource("test-feed", map[string]threat.Entry{
		"evil.example": {Status: threat.StatusSuspicious, Note: "test domain"},
	})

	tests := []struct {
		name, query, status, note string
	}{
		{"ip", "203.0.113.7", threat.StatusMalicious, "test C2"},
		{"subdomain", "cdn.evil.example.", threat.StatusSuspicious, "test domain"},
		{"clean", "198.51.100.9", threat.StatusClean, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := serve(ThreatLookupHandler(db), http.MethodGet,
				"/api/threat/lookup?ip="+tt.query, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			var got struct {
				Status string `json:"status"`
				Note   string `json:"note"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Status != tt.status || got.Note != tt.note {
				t.Fatalf("got status=%q note=%q, want status=%q note=%q",
					got.Status, got.Note, tt.status, tt.note)
			}
		})
	}
}

func TestThreatHandlerWithoutUpdater(t *testing.T) {
	db := threat.New()
	db.Insert("203.0.113.8", threat.Entry{Status: threat.StatusMalicious, Source: threat.SourceStatic})
	rec := serve(ThreatHandler(db, nil), http.MethodGet, "/api/threat", "")

	var got struct {
		Total int  `json:"total"`
		Feed  *any `json:"feed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Total != 1 || got.Feed != nil {
		t.Fatalf("beklenmeyen threat durumu: %+v", got)
	}
}

func TestEventsHandlerParsesFilters(t *testing.T) {
	s := &fakeStore{events: []event.Event{*event.New(event.SourceEmbra, event.TypeAlert)}}
	target := "/api/events?since=2026-07-10T10:00:00Z&until=2026-07-10T11:00:00Z" +
		"&pid=42&source=embra&type=alert&severity=high&limit=75"
	rec := serve(EventsHandler(s), http.MethodGet, target, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	f := s.lastFilter
	if f.PID != 42 || f.Source != "embra" || f.Type != "alert" ||
		f.Severity != "high" || f.Limit != 75 {
		t.Fatalf("filtreler çözümlenmedi: %+v", f)
	}
	if f.Since.IsZero() || f.Until.IsZero() {
		t.Fatalf("zaman filtreleri çözümlenmedi: %+v", f)
	}
}

func TestEventsHandlerStoreError(t *testing.T) {
	s := &fakeStore{queryErr: errors.New("db kapalı")}
	rec := serve(EventsHandler(s), http.MethodGet, "/api/events", "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
}

func TestClearAlertsHandler(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		s := &fakeStore{clearCount: 12}
		rec := serve(ClearAlertsHandler(s), http.MethodPost, "/api/alerts/clear", "{}")
		got := decodeAction(t, rec)
		if rec.Code != http.StatusOK || !got.Success || !s.clearCalled || got.Action != "clear_alerts" {
			t.Fatalf("beklenmeyen cevap: status=%d body=%+v called=%v", rec.Code, got, s.clearCalled)
		}
	})

	t.Run("store error", func(t *testing.T) {
		s := &fakeStore{clearErr: errors.New("salt okunur")}
		rec := serve(ClearAlertsHandler(s), http.MethodPost, "/api/alerts/clear", "{}")
		got := decodeAction(t, rec)
		if rec.Code != http.StatusInternalServerError || got.Success {
			t.Fatalf("beklenmeyen cevap: status=%d body=%+v", rec.Code, got)
		}
	})
}

func TestRequireToken(t *testing.T) {
	const token = "correct-token"
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	h := RequireToken(token)(next)

	t.Run("missing", func(t *testing.T) {
		called = false
		rec := serve(h, http.MethodPost, "/api/action", "")
		if rec.Code != http.StatusUnauthorized || called {
			t.Fatalf("yetkisiz istek geçti: status=%d called=%v", rec.Code, called)
		}
	})

	t.Run("bearer", func(t *testing.T) {
		called = false
		req := httptest.NewRequest(http.MethodPost, "/api/action", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent || !called {
			t.Fatalf("bearer token reddedildi: status=%d called=%v", rec.Code, called)
		}
	})

	t.Run("custom header", func(t *testing.T) {
		called = false
		req := httptest.NewRequest(http.MethodPost, "/api/action", nil)
		req.Header.Set("X-EMBRA-Token", token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent || !called {
			t.Fatalf("özel token başlığı reddedildi: status=%d called=%v", rec.Code, called)
		}
	})
}

func TestSignalPIDRejectsProtectedAndMissingTargets(t *testing.T) {
	if err := SignalPID(1, syscall.SIGCONT); err == nil {
		t.Fatal("PID 1 sinyal hedefi olamamalı")
	}
	if err := SignalPID(os.Getpid(), syscall.SIGCONT); err == nil {
		t.Fatal("EMBRA kendi PID'sini hedef alamamalı")
	}
	if err := SignalPID(1<<30, syscall.SIGCONT); err == nil {
		t.Fatal("olmayan PID hata döndürmeli")
	}
}

func TestSignalPIDStopsAndResumesOwnedChild(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("sleep başlatılamadı: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	if err := SignalPID(pid, syscall.SIGSTOP); err != nil {
		t.Fatalf("çocuk dondurulamadı: %v", err)
	}
	if !waitProcessState(pid, "T", time.Second) {
		t.Fatalf("PID %d stopped durumuna geçmedi", pid)
	}
	if err := SignalPID(pid, syscall.SIGCONT); err != nil {
		t.Fatalf("çocuk sürdürülemedi: %v", err)
	}
	if !waitProcessNotState(pid, "T", time.Second) {
		t.Fatalf("PID %d stopped durumundan çıkmadı", pid)
	}
}

func processState(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "State:\t") {
			fields := strings.Fields(strings.TrimPrefix(line, "State:\t"))
			if len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return ""
}

func waitProcessState(pid int, want string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if processState(pid) == want {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func waitProcessNotState(pid int, unwanted string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if state := processState(pid); state != "" && state != unwanted {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func TestRespondHandlers(t *testing.T) {
	rsp := respond.New(func(int) error { return nil }, func(*event.Event) {})

	rec := serve(RespondStatusHandler(rsp), http.MethodGet, "/api/respond", "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"enabled":false}` {
		t.Fatalf("başlangıç durumu hatalı: status=%d body=%q", rec.Code, rec.Body.String())
	}

	rec = serve(RespondEnableHandler(rsp), http.MethodPost, "/api/respond/enable", `{"enabled":true}`)
	got := decodeAction(t, rec)
	if rec.Code != http.StatusOK || !got.Success || !rsp.Enabled() {
		t.Fatalf("responder açılamadı: status=%d body=%+v enabled=%v", rec.Code, got, rsp.Enabled())
	}

	rec = serve(RespondEnableHandler(rsp), http.MethodPost, "/api/respond/enable", `{`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bozuk JSON status = %d", rec.Code)
	}
}
