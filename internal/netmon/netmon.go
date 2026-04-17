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

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"sysward/internal/threat"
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
	PID          uint32 `json:"pid"`
	Comm         string `json:"comm"`
	DstIP        string `json:"dst_ip"`
	DstPort      uint16 `json:"dst_port"`
	ThreatStatus string `json:"threat_status"` // "clean", "suspicious", "malicious"
	Count        uint64 `json:"count"`         // aynı (pid,ip,port) için connect sayısı
}

// Monitor, ring buffer okuyucusunu ve bağlantı tablosunu yönetir.
type Monitor struct {
	rd      *ringbuf.Reader
	threats *threat.DB

	mu    sync.RWMutex
	table map[string]*Connection
}

// New, verilen ring buffer map'i ve threat DB ile bir Monitor oluşturur.
func New(connEvents *ebpf.Map, threats *threat.DB) (*Monitor, error) {
	rd, err := ringbuf.NewReader(connEvents)
	if err != nil {
		return nil, fmt.Errorf("ring buffer okuyucu oluşturulamadı: %w", err)
	}
	return &Monitor{
		rd:      rd,
		threats: threats,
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
			continue
		}

		var ev connEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &ev); err != nil {
			continue
		}
		m.handle(&ev)
	}
}

// Close, ring buffer okuyucusunu kapatır ve Run()'ı sonlandırır.
func (m *Monitor) Close() error {
	return m.rd.Close()
}

func (m *Monitor) handle(ev *connEvent) {
	ip := ipString(ev.DstIP)
	comm := string(bytes.TrimRight(ev.Comm[:], "\x00"))
	key := fmt.Sprintf("%d|%s|%d", ev.PID, ip, ev.DstPort)

	m.mu.Lock()
	defer m.mu.Unlock()

	if c, ok := m.table[key]; ok {
		c.Count++
		return
	}

	m.table[key] = &Connection{
		PID:          ev.PID,
		Comm:         comm,
		DstIP:        ip,
		DstPort:      ev.DstPort,
		ThreatStatus: m.threats.Lookup(ip),
		Count:        1,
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
