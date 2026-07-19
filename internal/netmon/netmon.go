// internal/netmon/netmon.go
//
// eBPF ring buffer'ından connect() olaylarını okur, aktif bağlantı
// tablosunu tutar ve her yeni hedef IP'yi threat modülünden geçirir.
package netmon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"embra/internal/event"
	"embra/internal/threat"
)

// connEvent, bpf/syscall_counter.c içindeki `struct conn_event` ile
// birebir aynı bellek düzenine sahip olmalıdır (28 byte).
type connEvent struct {
	PID     uint32
	DstIP   uint32 // network byte order (big-endian)
	DstPort uint16 // host byte order
	Pad     uint16
	Comm    [16]byte
}

// Connection, frontend'e sunulan tek bir ağ bağlantısı kaydıdır.
type Connection struct {
	PID          uint32    `json:"pid"`
	Comm         string    `json:"comm"`
	DstIP        string    `json:"dst_ip"`
	DstPort      uint16    `json:"dst_port"`
	ThreatStatus string    `json:"threat_status"`         // "clean", "suspicious", "malicious"
	ThreatNote   string    `json:"threat_note,omitempty"` // feed bağlamı ("ThreatFox: Cobalt Strike" gibi)
	Count        uint64    `json:"count"`                 // aynı (pid,ip,port) için connect sayısı
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

// Monitor, ring buffer okuyucusunu ve bağlantı tablosunu yönetir.
type Monitor struct {
	rd      *ringbuf.Reader
	threats *threat.DB
	publish func(*event.Event) // timeline'a event basar (nil olabilir)

	mu         sync.RWMutex
	table      map[string]*Connection
	readErrs   atomic.Uint64
	decodeErrs atomic.Uint64
}

// New, verilen ring buffer map'i ve threat DB ile bir Monitor oluşturur.
// publish nil değilse her connect olayı event bus'a da basılır.
func New(connEvents *ebpf.Map, threats *threat.DB, publish func(*event.Event)) (*Monitor, error) {
	rd, err := ringbuf.NewReader(connEvents)
	if err != nil {
		return nil, fmt.Errorf("ring buffer okuyucu oluşturulamadı: %w", err)
	}
	return &Monitor{
		rd:      rd,
		threats: threats,
		publish: publish,
		table:   make(map[string]*Connection),
	}, nil
}

// Run, ring buffer'ı sürekli okur. Close() çağrılana kadar bloklar.
// Genellikle ayrı bir goroutine içinde çalıştırılır.
func (m *Monitor) Run() {
	for {
		record, err := m.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			m.readErrs.Add(1)
			continue
		}

		var ev connEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &ev); err != nil {
			m.decodeErrs.Add(1)
			continue
		}
		m.handle(&ev)
	}
}

// Close, ring buffer okuyucusunu kapatır ve Run()'ı sonlandırır.
func (m *Monitor) Close() error {
	return m.rd.Close()
}

// Stats, userspace ring-buffer okuma ve çözümleme hata toplamlarını döndürür.
func (m *Monitor) Stats() (readErrs, decodeErrs uint64) {
	return m.readErrs.Load(), m.decodeErrs.Load()
}

func (m *Monitor) handle(ev *connEvent) {
	ip := ipString(ev.DstIP)
	comm := string(bytes.TrimRight(ev.Comm[:], "\x00"))
	key := fmt.Sprintf("%d|%s|%d", ev.PID, ip, ev.DstPort)
	status := m.threats.Lookup(ip)
	note := ""
	if status != threat.StatusClean {
		note = m.threats.Note(ip)
	}

	now := time.Now()
	m.mu.Lock()
	if c, ok := m.table[key]; ok {
		c.Count++
		c.LastSeen = now
	} else {
		m.table[key] = &Connection{
			PID:          ev.PID,
			Comm:         comm,
			DstIP:        ip,
			DstPort:      ev.DstPort,
			ThreatStatus: status,
			ThreatNote:   note,
			Count:        1,
			FirstSeen:    now,
			LastSeen:     now,
		}
	}
	m.mu.Unlock()

	// Her connect denemesi timeline'a düşer (tablo tekilleştirir, geçmiş etmez).
	if m.publish != nil {
		e := event.New(event.SourceEmbra, event.TypeNetConnect)
		e.PID = ev.PID
		e.Comm = comm
		e.Severity = threatSeverity(status)
		e.Message = fmt.Sprintf("%s → %s:%d", comm, ip, ev.DstPort)
		e.Fields = map[string]string{
			"dst_ip":        ip,
			"dst_port":      fmt.Sprintf("%d", ev.DstPort),
			"threat_status": status,
		}
		if note != "" {
			e.Fields["threat_note"] = note
			e.Message += " — " + note
		}
		if status != threat.StatusClean {
			e.Fields["technique"] = "T1071" // zararlı hedef → komuta-kontrol
		}
		m.publish(e)
	}
}

// threatSeverity, threat durumunu event önem derecesine çevirir.
func threatSeverity(status string) string {
	switch status {
	case threat.StatusMalicious:
		return "critical"
	case threat.StatusSuspicious:
		return "medium"
	default:
		return "info"
	}
}

// Snapshot, bağlantı tablosunun kopyasını döndürür (zararlı önce, sonra
// IP'ye göre sıralı). Handler tarafından JSON olarak sunulur.
func (m *Monitor) Snapshot() []Connection {
	m.mu.RLock()
	out := make([]Connection, 0, len(m.table))
	for _, c := range m.table {
		out = append(out, *c)
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		// Zararlı bağlantılar en üstte
		if (out[i].ThreatStatus == threat.StatusMalicious) != (out[j].ThreatStatus == threat.StatusMalicious) {
			return out[i].ThreatStatus == threat.StatusMalicious
		}
		if out[i].DstIP != out[j].DstIP {
			return out[i].DstIP < out[j].DstIP
		}
		return out[i].DstPort < out[j].DstPort
	})
	return out
}

// ipString, network byte order'daki bir __be32'yi noktalı IPv4'e çevirir.
func ipString(beIP uint32) string {
	b := make(net.IP, 4)
	binary.LittleEndian.PutUint32(b, beIP)
	return b.String()
}
