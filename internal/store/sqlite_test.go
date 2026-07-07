package store

import (
	"path/filepath"
	"testing"
	"time"

	"embra/internal/event"
)

func openTemp(t *testing.T) *SQLite {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestAppendAndQuery(t *testing.T) {
	s := openTemp(t)

	e1 := event.New(event.SourceEmbra, event.TypeNetConnect)
	e1.PID = 42
	e1.Comm = "curl"
	e1.Severity = "info"
	e1.Fields = map[string]string{"dst_ip": "1.2.3.4", "dst_port": "443"}

	e2 := event.New(event.SourceEmbra, event.TypeAlert)
	e2.PID = 99
	e2.Severity = "critical"
	e2.Message = "test alarmı"

	for _, ev := range []*event.Event{e1, e2} {
		if err := s.Append(ev); err != nil {
			t.Fatal(err)
		}
	}

	// Filtresiz: ikisi de, yeniden eskiye.
	all, err := s.Query(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("2 event bekleniyordu, %d geldi", len(all))
	}
	if all[0].Type != event.TypeAlert {
		t.Errorf("en yeni event alert olmalıydı, %q geldi", all[0].Type)
	}

	// PID filtresi + fields JSON gidiş-dönüşü.
	got, err := s.Query(Filter{PID: 42})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Comm != "curl" {
		t.Fatalf("PID=42 için curl bekleniyordu: %+v", got)
	}
	if got[0].Fields["dst_ip"] != "1.2.3.4" {
		t.Errorf("fields JSON gidiş-dönüşü bozuk: %+v", got[0].Fields)
	}

	// Severity filtresi.
	crit, err := s.Query(Filter{Severity: "critical"})
	if err != nil {
		t.Fatal(err)
	}
	if len(crit) != 1 || crit[0].PID != 99 {
		t.Fatalf("critical için PID 99 bekleniyordu: %+v", crit)
	}
}

func TestQuerySinceUntil(t *testing.T) {
	s := openTemp(t)

	old := event.New(event.SourceEmbra, event.TypeNetConnect)
	old.Time = time.Now().Add(-2 * time.Hour)
	fresh := event.New(event.SourceEmbra, event.TypeNetConnect)

	if err := s.Append(old); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(fresh); err != nil {
		t.Fatal(err)
	}

	got, err := s.Query(Filter{Since: time.Now().Add(-1 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("since filtresi 1 event döndürmeliydi, %d geldi", len(got))
	}
}

func TestPrune(t *testing.T) {
	s := openTemp(t)

	old := event.New(event.SourceEmbra, event.TypeNetConnect)
	old.Time = time.Now().Add(-48 * time.Hour)
	if err := s.Append(old); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := s.Append(event.New(event.SourceEmbra, event.TypeNetConnect)); err != nil {
			t.Fatal(err)
		}
	}

	// Yaş: 24 saatten eski tek kayıt silinmeli; satır limiti: 3 kalmalı.
	if err := s.Prune(24*time.Hour, 3); err != nil {
		t.Fatal(err)
	}
	got, err := s.Query(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("prune sonrası 3 kayıt bekleniyordu, %d var", len(got))
	}
}

func TestQueryLimitClamp(t *testing.T) {
	s := openTemp(t)
	for i := 0; i < 10; i++ {
		if err := s.Append(event.New(event.SourceEmbra, event.TypeNetConnect)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Query(Filter{Limit: 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("limit=4 için 4 kayıt bekleniyordu, %d geldi", len(got))
	}
}

func TestQueryCombinedFiltersAndUntil(t *testing.T) {
	s := openTemp(t)
	base := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	events := []*event.Event{
		{Time: base, Source: event.SourceEmbra, Type: event.TypeAlert, PID: 10, Severity: "high"},
		{Time: base.Add(time.Minute), Source: event.SourceTetragon, Type: event.TypeAlert, PID: 10, Severity: "high"},
		{Time: base.Add(2 * time.Minute), Source: event.SourceEmbra, Type: event.TypeNetConnect, PID: 10, Severity: "high"},
		{Time: base.Add(3 * time.Minute), Source: event.SourceEmbra, Type: event.TypeAlert, PID: 11, Severity: "high"},
	}
	for _, ev := range events {
		if err := s.Append(ev); err != nil {
			t.Fatal(err)
		}
	}

	got, err := s.Query(Filter{
		Until: base.Add(30 * time.Second), PID: 10,
		Source: event.SourceEmbra, Type: event.TypeAlert, Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Time.UnixMilli() != base.UnixMilli() {
		t.Fatalf("birleşik filtre yanlış kayıt döndürdü: %+v", got)
	}
}

func TestQueryDefaultLimit(t *testing.T) {
	s := openTemp(t)
	for i := 0; i < defaultLimit+5; i++ {
		if err := s.Append(event.New(event.SourceEmbra, event.TypeNetConnect)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Query(Filter{Limit: -1})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != defaultLimit {
		t.Fatalf("negatif limit varsayılan %d olmalıydı: %d", defaultLimit, len(got))
	}
}

func TestPruneAgeOnlyWhenRowLimitDisabled(t *testing.T) {
	s := openTemp(t)
	old := event.New(event.SourceEmbra, event.TypeNetConnect)
	old.Time = time.Now().Add(-72 * time.Hour)
	if err := s.Append(old); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := s.Append(event.New(event.SourceEmbra, event.TypeNetConnect)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Prune(24*time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	got, err := s.Query(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("yalnız eski kayıt silinmeliydi: %d", len(got))
	}
}

func TestClearAlertsMatchesAnomalyPanel(t *testing.T) {
	s := openTemp(t)
	tests := []struct {
		typ, severity string
		deleted       bool
	}{
		{event.TypeAlert, "medium", true},
		{event.TypeNetConnect, "high", true},
		{event.TypeFileOpen, "critical", true},
		{event.TypeNetConnect, "medium", false},
		{event.TypeProcessExec, "info", false},
		{event.TypeProcessExit, "low", false},
	}
	for i, tt := range tests {
		ev := event.New(event.SourceEmbra, tt.typ)
		ev.PID = uint32(i + 1)
		ev.Severity = tt.severity
		if err := s.Append(ev); err != nil {
			t.Fatal(err)
		}
	}

	n, err := s.ClearAlerts()
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("3 anomali silinmeliydi: %d", n)
	}
	left, err := s.Query(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 3 {
		t.Fatalf("3 telemetri kaydı kalmalıydı: %+v", left)
	}
	for _, ev := range left {
		if ev.Type == event.TypeAlert || ev.Severity == "high" || ev.Severity == "critical" {
			t.Fatalf("anomali kaydı silinmeden kaldı: %+v", ev)
		}
	}
}

func TestClosedStoreReturnsErrors(t *testing.T) {
	s := openTemp(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(event.New(event.SourceEmbra, event.TypeNetConnect)); err == nil {
		t.Error("kapalı store Append hatası döndürmeli")
	}
	if _, err := s.Query(Filter{}); err == nil {
		t.Error("kapalı store Query hatası döndürmeli")
	}
	if err := s.Prune(time.Hour, 10); err == nil {
		t.Error("kapalı store Prune hatası döndürmeli")
	}
	if _, err := s.ClearAlerts(); err == nil {
		t.Error("kapalı store ClearAlerts hatası döndürmeli")
	}
}
