package dnsmon

import (
	"testing"
	"time"

	"embra/internal/event"
	"embra/internal/threat"

	"golang.org/x/net/dns/dnsmessage"
)

// buildResponse, verilen soru adı ve A kaydı adresleriyle bir DNS yanıtı üretir.
func buildResponse(t *testing.T, qname string, addrs ...[4]byte) []byte {
	t.Helper()
	name := dnsmessage.MustNewName(qname)
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	for _, a := range addrs {
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: a},
		})
	}
	data, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// ipv4Packet, DNS yükünü minimal bir IPv4+UDP zarfına koyar (kaynak port 53).
func ipv4Packet(payload []byte) []byte {
	pkt := make([]byte, 28+len(payload))
	pkt[0] = 0x45 // IPv4, IHL 5
	pkt[9] = 17   // UDP
	pkt[20] = 0   // kaynak port 53
	pkt[21] = 53
	pkt[23] = 137 // hedef port (rastgele)
	copy(pkt[28:], payload)
	return pkt
}

func newTestMonitor(db *threat.DB) (*Monitor, *[]*event.Event) {
	var got []*event.Event
	m := New(db, func(e *event.Event) { got = append(got, e) })
	return m, &got
}

func TestMaliciousDomainQuery(t *testing.T) {
	db := threat.New()
	db.ReplaceSource(threat.SourceFeed, map[string]threat.Entry{
		"evil.example.com": {Status: threat.StatusMalicious, Note: "USOM zararlı adres (kritiklik 4)"},
	})
	m, got := newTestMonitor(db)

	m.handlePacket(ipv4Packet(buildResponse(t, "evil.example.com.", [4]byte{198, 51, 100, 7})))

	if len(*got) != 1 {
		t.Fatalf("1 event beklenirdi: %d", len(*got))
	}
	e := (*got)[0]
	if e.Type != event.TypeDNSQuery || e.Severity != "critical" {
		t.Fatalf("beklenmeyen event: %+v", e)
	}
	if e.Fields["domain"] != "evil.example.com" || e.Fields["resolved_ips"] != "198.51.100.7" {
		t.Fatalf("beklenmeyen alanlar: %+v", e.Fields)
	}
	// Çözümlenen IP artık DB'de: o IP'ye bağlantı netmon'da işaretlenir.
	if db.Lookup("198.51.100.7") != threat.StatusMalicious {
		t.Fatal("çözümlenen IP DB'ye işlenmeliydi")
	}
}

func TestSubdomainMatchesAndDedup(t *testing.T) {
	db := threat.New()
	db.ReplaceSource(threat.SourceFeed, map[string]threat.Entry{
		"evil.example.com": {Status: threat.StatusSuspicious},
	})
	m, got := newTestMonitor(db)

	pkt := ipv4Packet(buildResponse(t, "cdn.evil.example.com.", [4]byte{198, 51, 100, 8}))
	m.handlePacket(pkt)
	m.handlePacket(pkt) // dedup penceresi içinde tekrar

	if len(*got) != 1 {
		t.Fatalf("dedup çalışmalıydı: %d event", len(*got))
	}
	if (*got)[0].Severity != "medium" {
		t.Fatalf("suspicious → medium beklenirdi: %s", (*got)[0].Severity)
	}
}

func TestCleanDomainIgnored(t *testing.T) {
	db := threat.New()
	m, got := newTestMonitor(db)
	m.handlePacket(ipv4Packet(buildResponse(t, "temiz.example.org.", [4]byte{192, 0, 2, 1})))
	if len(*got) != 0 {
		t.Fatalf("temiz domain event üretmemeliydi: %d", len(*got))
	}
}

func TestGarbagePacketIgnored(t *testing.T) {
	db := threat.New()
	m, got := newTestMonitor(db)
	m.handlePacket([]byte{0x45, 1, 2})
	m.handlePacket(make([]byte, 28)) // IPv4 değil
	badIHL := make([]byte, 28)
	badIHL[0] = 0x44 // IHL 16 byte: geçersiz
	m.handlePacket(badIHL)
	truncatedIHL := make([]byte, 28)
	truncatedIHL[0] = 0x46 // IHL 24 + UDP 8 gerekir, paket kısa
	m.handlePacket(truncatedIHL)
	m.handlePacket(ipv4Packet([]byte("dns degil")))
	if len(*got) != 0 {
		t.Fatalf("bozuk paket event üretmemeliydi: %d", len(*got))
	}
}

func TestMaliciousQueryWithoutAnswerStillAlerts(t *testing.T) {
	db := threat.New()
	db.ReplaceSource(threat.SourceFeed, map[string]threat.Entry{
		"evil.example.com": {Status: threat.StatusMalicious},
	})
	m, got := newTestMonitor(db)
	m.handlePacket(ipv4Packet(buildResponse(t, "evil.example.com.")))

	if len(*got) != 1 {
		t.Fatalf("cevapsız zararlı sorgu görünür olmalı: %d", len(*got))
	}
	if _, ok := (*got)[0].Fields["resolved_ips"]; ok {
		t.Fatalf("adres cevabı yokken resolved_ips olmamalı: %+v", (*got)[0].Fields)
	}
}

func TestCNAMEAndAAAAResponse(t *testing.T) {
	db := threat.New()
	db.ReplaceSource(threat.SourceFeed, map[string]threat.Entry{
		"evil.example.com": {Status: threat.StatusMalicious, Note: "CNAME IOC"},
	})
	m, got := newTestMonitor(db)

	query := dnsmessage.MustNewName("clean.example.org.")
	bad := dnsmessage.MustNewName("evil.example.com.")
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: query, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: query, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET},
				Body:   &dnsmessage.CNAMEResource{CNAME: bad},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: bad, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
				Body: &dnsmessage.AAAAResource{AAAA: [16]byte{
					0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7,
				}},
			},
		},
	}
	payload, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m.handlePacket(ipv4Packet(payload))

	if len(*got) != 1 || (*got)[0].Fields["domain"] != "evil.example.com" ||
		(*got)[0].Fields["resolved_ips"] != "2001:db8::7" {
		t.Fatalf("CNAME/AAAA zinciri yakalanmadı: %+v", *got)
	}
	if db.Lookup("2001:db8::7") != threat.StatusMalicious {
		t.Fatal("AAAA adresi threat DB'ye eklenmeliydi")
	}
}

func TestInspectWithoutPublisherStillMarksResolvedIP(t *testing.T) {
	db := threat.New()
	db.ReplaceSource(threat.SourceFeed, map[string]threat.Entry{
		"evil.example.com": {Status: threat.StatusSuspicious},
	})
	m := New(db, nil)
	m.inspect(buildResponse(t, "evil.example.com.", [4]byte{192, 0, 2, 55}))
	if db.Lookup("192.0.2.55") != threat.StatusSuspicious {
		t.Fatal("publisher olmadan da DNS çözümü DB'ye işlenmeli")
	}
}

func TestDNSResolutionDoesNotOverwriteFeedContext(t *testing.T) {
	db := threat.New()
	db.ReplaceSource(threat.SourceFeed, map[string]threat.Entry{
		"evil.example.com": {Status: threat.StatusMalicious},
		"198.51.100.44":    {Status: threat.StatusMalicious, Note: "Feodo: özgün aile"},
	})
	m, _ := newTestMonitor(db)
	m.inspect(buildResponse(t, "evil.example.com.", [4]byte{198, 51, 100, 44}))
	if note := db.Note("198.51.100.44"); note != "Feodo: özgün aile" {
		t.Fatalf("DNS notu feed bağlamının üstüne yazdı: %q", note)
	}
}

func TestMarkSeenExpiresAndPrunesOldDomains(t *testing.T) {
	m := New(threat.New(), nil)
	m.seen["old.example"] = time.Now().Add(-dedupWindow - time.Second)
	if !m.markSeen("old.example") {
		t.Fatal("süresi dolan domain yeniden yayınlanabilmeli")
	}
	if m.markSeen("old.example") {
		t.Fatal("pencere içindeki tekrar bastırılmalı")
	}
	m.seen["stale.example"] = time.Now().Add(-dedupWindow - time.Second)
	if !m.markSeen("fresh.example") {
		t.Fatal("yeni domain yayınlanabilmeli")
	}
	if _, ok := m.seen["stale.example"]; ok {
		t.Fatal("süresi dolmuş dedup kaydı budanmalı")
	}
}

func TestDNSHelpers(t *testing.T) {
	if severity(threat.StatusMalicious) != "critical" || severity(threat.StatusSuspicious) != "medium" {
		t.Fatal("DNS severity eşlemesi hatalı")
	}
	if htons(0x1234) != 0x3412 {
		t.Fatalf("htons byte sırası hatalı: %#x", htons(0x1234))
	}
}
