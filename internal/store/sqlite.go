// internal/store/sqlite.go
//
// Store'un gömülü SQLite implementasyonu. modernc.org/sqlite pure-Go'dur:
// CGO gerektirmez, EMBRA'nın statik tek-binary dağıtımını bozmaz.
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"embra/internal/event"
)

const (
	defaultLimit = 200
	maxLimit     = 5000
)

// SQLite, tek dosyalık gömülü event deposudur.
type SQLite struct {
	db *sql.DB
}

// OpenSQLite, verilen yoldaki veritabanını açar (yoksa oluşturur) ve
// şemayı hazırlar.
func OpenSQLite(path string) (*SQLite, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("sqlite açılamadı: %w", err)
	}
	// Tek bağlantı: yazma yoğun iş yükünde SQLITE_BUSY çekişmesini kökten
	// önler; mevcut event hacmi için fazlasıyla yeterli.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL",   // yazar okuyucuyu bloklamasın
		"PRAGMA synchronous=NORMAL", // WAL ile güvenli, belirgin hızlı
		"PRAGMA busy_timeout=5000",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("pragma (%s): %w", p, err)
		}
	}

	const schema = `
	CREATE TABLE IF NOT EXISTS events (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		ts        INTEGER NOT NULL, -- unix milisaniye
		source    TEXT NOT NULL,
		type      TEXT NOT NULL,
		pid       INTEGER,
		ppid      INTEGER,
		comm      TEXT,
		binary    TEXT,
		user      TEXT,
		container TEXT,
		severity  TEXT,
		message   TEXT,
		fields    TEXT -- JSON
	);
	CREATE INDEX IF NOT EXISTS idx_events_ts     ON events(ts);
	CREATE INDEX IF NOT EXISTS idx_events_pid    ON events(pid);
	CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("şema oluşturulamadı: %w", err)
	}
	return &SQLite{db: db}, nil
}

// Append, tek bir event'i depoya yazar.
func (s *SQLite) Append(ev *event.Event) error {
	var fields any // NULL varsayılan
	if len(ev.Fields) > 0 {
		b, err := json.Marshal(ev.Fields)
		if err != nil {
			return fmt.Errorf("fields serileştirilemedi: %w", err)
		}
		fields = string(b)
	}
	_, err := s.db.Exec(`
		INSERT INTO events (ts, source, type, pid, ppid, comm, binary, user, container, severity, message, fields)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Time.UnixMilli(), ev.Source, ev.Type, ev.PID, ev.PPID,
		ev.Comm, ev.Binary, ev.User, ev.Container, ev.Severity, ev.Message, fields,
	)
	return err
}

// Query, filtreye uyan event'leri yeniden-eskiye sıralı döndürür.
func (s *SQLite) Query(f Filter) ([]event.Event, error) {
	var where []string
	var args []any
	if !f.Since.IsZero() {
		where = append(where, "ts >= ?")
		args = append(args, f.Since.UnixMilli())
	}
	if !f.Until.IsZero() {
		where = append(where, "ts <= ?")
		args = append(args, f.Until.UnixMilli())
	}
	if f.PID != 0 {
		where = append(where, "pid = ?")
		args = append(args, f.PID)
	}
	if f.Source != "" {
		where = append(where, "source = ?")
		args = append(args, f.Source)
	}
	if f.Type != "" {
		where = append(where, "type = ?")
		args = append(args, f.Type)
	}
	if f.Severity != "" {
		where = append(where, "severity = ?")
		args = append(args, f.Severity)
	}

	q := "SELECT id, ts, source, type, pid, ppid, comm, binary, user, container, severity, message, fields FROM events"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]event.Event, 0, 64)
	for rows.Next() {
		var ev event.Event
		var ts int64
		var fields sql.NullString
		if err := rows.Scan(&ev.ID, &ts, &ev.Source, &ev.Type, &ev.PID, &ev.PPID,
			&ev.Comm, &ev.Binary, &ev.User, &ev.Container, &ev.Severity, &ev.Message, &fields); err != nil {
			return nil, err
		}
		ev.Time = time.UnixMilli(ts)
		if fields.Valid && fields.String != "" {
			_ = json.Unmarshal([]byte(fields.String), &ev.Fields)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// Prune, retention politikasını uygular: önce yaşa göre, sonra (verilmişse)
// toplam satır sınırına göre eski kayıtları siler.
func (s *SQLite) Prune(olderThan time.Duration, maxRows int64) error {
	cutoff := time.Now().Add(-olderThan).UnixMilli()
	if _, err := s.db.Exec("DELETE FROM events WHERE ts < ?", cutoff); err != nil {
		return err
	}
	if maxRows > 0 {
		_, err := s.db.Exec(`
			DELETE FROM events WHERE id NOT IN
			(SELECT id FROM events ORDER BY id DESC LIMIT ?)`, maxRows)
		if err != nil {
			return err
		}
	}
	return nil
}

// ClearAlerts, anomali paneli neyi gösteriyorsa onu siler: kural/korelasyon
// alarmları (type=alert) ve yüksek/kritik güvenlik olayları. Bilgi amaçlı
// telemetri (exec/exit, düşük önem) dokunulmaz. Silinen satır sayısını döndürür.
func (s *SQLite) ClearAlerts() (int64, error) {
	res, err := s.db.Exec(
		"DELETE FROM events WHERE type = 'alert' OR severity IN ('high','critical')")
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Close, veritabanını kapatır.
func (s *SQLite) Close() error { return s.db.Close() }
