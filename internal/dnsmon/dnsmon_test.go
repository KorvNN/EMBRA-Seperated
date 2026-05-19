package dnsmon

import (
	"testing"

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
	m.handlePacket(ipv4Packet([]byte("dns degil")))
	if len(*got) != 0 {
		t.Fatalf("bozuk paket event üretmemeliydi: %d", len(*got))
	}
}
