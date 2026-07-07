package netmon

import (
	"encoding/binary"
	"net"
	"testing"

	"embra/internal/event"
	"embra/internal/threat"
)

func rawIP(t *testing.T, ip string) uint32 {
	t.Helper()
	b := net.ParseIP(ip).To4()
	if b == nil {
		t.Fatalf("geçersiz test IP'si: %s", ip)
	}
	return binary.LittleEndian.Uint32(b)
}

func rawConn(t *testing.T, pid uint32, comm, ip string, port uint16) *connEvent {
	t.Helper()
	ev := &connEvent{PID: pid, DstIP: rawIP(t, ip), DstPort: port}
	copy(ev.Comm[:], comm)
	return ev
}

func testMonitor(db *threat.DB) (*Monitor, *[]*event.Event) {
	var published []*event.Event
	m := &Monitor{
		threats: db,
		publish: func(ev *event.Event) {
			published = append(published, ev)
		},
		table: make(map[string]*Connection),
	}
	return m, &published
}

func TestHandleCleanConnection(t *testing.T) {
	m, published := testMonitor(threat.New())
	m.handle(rawConn(t, 42, "curl", "198.51.100.10", 443))

	if len(*published) != 1 {
		t.Fatalf("1 event bekleniyordu: %d", len(*published))
	}
	ev := (*published)[0]
	if ev.Type != event.TypeNetConnect || ev.PID != 42 || ev.Comm != "curl" || ev.Severity != "info" {
		t.Fatalf("beklenmeyen event: %+v", ev)
	}
	if ev.Fields["dst_ip"] != "198.51.100.10" || ev.Fields["dst_port"] != "443" ||
		ev.Fields["threat_status"] != threat.StatusClean {
		t.Fatalf("bağlantı alanları hatalı: %+v", ev.Fields)
	}
	if _, ok := ev.Fields["technique"]; ok {
		t.Fatalf("temiz bağlantı ATT&CK tekniği taşımamalı: %+v", ev.Fields)
	}

	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].Count != 1 || snap[0].ThreatStatus != threat.StatusClean ||
		snap[0].FirstSeen.IsZero() || snap[0].LastSeen.IsZero() {
		t.Fatalf("snapshot hatalı: %+v", snap)
	}
}

func TestHandleMaliciousConnectionCarriesThreatContext(t *testing.T) {
	db := threat.New()
	db.Insert("203.0.113.9", threat.Entry{
		Status: threat.StatusMalicious,
		Note:   "ThreatFox: test C2",
		Source: threat.SourceFeed,
	})
	m, published := testMonitor(db)
	m.handle(rawConn(t, 77, "agent", "203.0.113.9", 8443))

	ev := (*published)[0]
	if ev.Severity != "critical" || ev.Fields["technique"] != "T1071" ||
		ev.Fields["threat_note"] != "ThreatFox: test C2" {
		t.Fatalf("threat bağlamı event'e taşınmadı: %+v", ev)
	}
	if got := m.Snapshot()[0]; got.ThreatStatus != threat.StatusMalicious ||
		got.ThreatNote != "ThreatFox: test C2" {
		t.Fatalf("threat bağlamı snapshot'a taşınmadı: %+v", got)
	}
}

func TestHandleDeduplicatesSnapshotButPublishesEveryAttempt(t *testing.T) {
	m, published := testMonitor(threat.New())
	raw := rawConn(t, 12, "wget", "192.0.2.4", 80)
	m.handle(raw)
	first := m.Snapshot()[0]
	m.handle(raw)

	snap := m.Snapshot()
	if len(snap) != 1 || snap[0].Count != 2 {
		t.Fatalf("aynı bağlantı tek satırda sayılmalıydı: %+v", snap)
	}
	if snap[0].FirstSeen != first.FirstSeen || snap[0].LastSeen.Before(first.LastSeen) {
		t.Fatalf("first/last seen hatalı: first=%+v second=%+v", first, snap[0])
	}
	if len(*published) != 2 {
		t.Fatalf("her deneme timeline'a yayınlanmalıydı: %d", len(*published))
	}
}

func TestSnapshotSortsMaliciousFirstAndReturnsCopies(t *testing.T) {
	db := threat.New()
	db.Insert("203.0.113.5", threat.Entry{Status: threat.StatusMalicious, Source: threat.SourceFeed})
	m, _ := testMonitor(db)
	m.handle(rawConn(t, 1, "clean", "10.0.0.2", 80))
	m.handle(rawConn(t, 2, "bad", "203.0.113.5", 443))

	snap := m.Snapshot()
	if len(snap) != 2 || snap[0].ThreatStatus != threat.StatusMalicious {
		t.Fatalf("zararlı bağlantı ilk sırada olmalıydı: %+v", snap)
	}
	snap[0].Count = 999
	if got := m.Snapshot()[0].Count; got != 1 {
		t.Fatalf("Snapshot iç tabloyu dışarı açtı: count=%d", got)
	}
}

func TestHandleWithoutPublisherStillTracksConnection(t *testing.T) {
	m := &Monitor{threats: threat.New(), table: make(map[string]*Connection)}
	m.handle(rawConn(t, 3, "nc", "192.0.2.8", 4444))
	if len(m.Snapshot()) != 1 {
		t.Fatal("publisher olmadan bağlantı tablosu güncellenmeli")
	}
}

func TestThreatSeverity(t *testing.T) {
	tests := map[string]string{
		threat.StatusClean:      "info",
		threat.StatusSuspicious: "medium",
		threat.StatusMalicious:  "critical",
		"unknown":               "info",
	}
	for status, want := range tests {
		if got := threatSeverity(status); got != want {
			t.Errorf("threatSeverity(%q) = %q, want %q", status, got, want)
		}
	}
}

func TestIPString(t *testing.T) {
	if got := ipString(rawIP(t, "203.0.113.99")); got != "203.0.113.99" {
		t.Fatalf("ipString = %q", got)
	}
}
