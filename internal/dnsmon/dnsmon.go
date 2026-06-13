// internal/dnsmon — DNS görünürlüğü.
//
// AF_PACKET soketiyle UDP/53 trafiğini dinler (klasik BPF filtresi kernel'de
// eler, kullanıcı alanına yalnız DNS paketleri düşer) ve sorgulanan alan
// adlarını threat DB'sindeki domain IOC'leriyle LOKAL olarak eşleştirir.
// Eşleşen sorgu timeline'a "dns_query" event'i olarak düşer; yanıttaki
// A/AAAA kayıtları DB'ye SourceDNS ile işlenir — böylece o IP'ye giden
// sonraki bağlantı, süreç kimliğiyle birlikte zararlı olarak işaretlenir.
//
// Sınırlar: paket yakalama süreç bilgisi vermez (event PID'sizdir);
// DNS-over-TLS/HTTPS görünmez; yalnız IPv4 taşıyıcı paketler izlenir.
package dnsmon

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"embra/internal/event"
	"embra/internal/threat"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const dedupWindow = 2 * time.Minute

// Monitor, DNS paket dinleyicisidir.
type Monitor struct {
	db      *threat.DB
	publish func(*event.Event) // nil olabilir

	fd   int
	mu   sync.Mutex
	seen map[string]time.Time // domain → son event zamanı (dedup)
}

// New bir Monitor kurar; Start çağrılana dek soket açılmaz.
func New(db *threat.DB, publish func(*event.Event)) *Monitor {
	return &Monitor{db: db, publish: publish, fd: -1, seen: map[string]time.Time{}}
}

// Start, AF_PACKET soketini açıp okuma döngüsünü başlatır.
// CAP_NET_RAW (pratikte root) gerektirir.
func (m *Monitor) Start() error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("AF_PACKET soketi açılamadı: %w", err)
	}
	if err := attachFilter(fd); err != nil {
		unix.Close(fd)
		return fmt.Errorf("BPF filtresi takılamadı: %w", err)
	}
	m.fd = fd
	go m.readLoop()
	return nil
}

// Close, soketi kapatır; okuma döngüsü hata alıp döner.
func (m *Monitor) Close() {
	if m.fd >= 0 {
		unix.Close(m.fd)
	}
}

func (m *Monitor) readLoop() {
	buf := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(m.fd, buf, 0)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return // soket kapatıldı
		}
		m.handlePacket(buf[:n])
	}
}

// handlePacket, tek bir IPv4/UDP/53 paketini çözer ve eşleştirir.
// Filtre kernel'de eledi; yine de savunmacı doğrulama yapılır.
func (m *Monitor) handlePacket(pkt []byte) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return
	}
	m.inspect(pkt[ihl+8:])
}

// inspect, DNS mesajındaki soru ve CNAME adlarını IOC listesiyle karşılaştırır.
func (m *Monitor) inspect(payload []byte) {
	var msg dnsmessage.Message
	if err := msg.Unpack(payload); err != nil {
		return
	}

	var badName, status, note string
	check := func(n dnsmessage.Name) {
		if badName != "" {
			return
		}
		name := strings.TrimSuffix(n.String(), ".")
		if st, nt := m.db.LookupDomain(name); st != threat.StatusClean {
			badName, status, note = name, st, nt
		}
	}
	for _, q := range msg.Questions {
		check(q.Name)
	}
	for _, a := range msg.Answers {
		if c, ok := a.Body.(*dnsmessage.CNAMEResource); ok {
			check(c.CNAME)
		}
	}
	if badName == "" {
		return
	}

	// Yanıttaki adresler DB'ye işlenir: bu IP'lere sonradan bağlanan süreç
	// netmon üzerinden (PID'li) zararlı bağlantı olarak görünür.
	var ips []string
	for _, a := range msg.Answers {
		var ip net.IP
		switch r := a.Body.(type) {
		case *dnsmessage.AResource:
			ip = net.IP(r.A[:])
		case *dnsmessage.AAAAResource:
			ip = net.IP(r.AAAA[:])
		default:
			continue
		}
		s := ip.String()
		ips = append(ips, s)
		m.db.Insert(s, threat.Entry{
			Status: status,
			Note:   "zararlı domain çözümü: " + badName,
			Source: threat.SourceDNS,
		})
	}

	if m.publish == nil || !m.markSeen(badName) {
		return
	}
	e := event.New(event.SourceEmbra, event.TypeDNSQuery)
	e.Severity = severity(status)
	e.Message = "zararlı domain sorgusu: " + badName
	if note != "" {
		e.Message += " — " + note
	}
	e.Fields = map[string]string{
		"domain":        badName,
		"threat_status": status,
		"technique":     "T1071.004", // DNS üzerinden komuta-kontrol
	}
	if note != "" {
		e.Fields["threat_note"] = note
	}
	if len(ips) > 0 {
		e.Fields["resolved_ips"] = strings.Join(ips, ", ")
	}
	m.publish(e)
}

// markSeen, domain için dedup penceresini işletir; event basılacaksa true.
func (m *Monitor) markSeen(domain string) bool {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.seen[domain]; ok && now.Sub(t) < dedupWindow {
		return false
	}
	for d, t := range m.seen {
		if now.Sub(t) >= dedupWindow {
			delete(m.seen, d)
		}
	}
	m.seen[domain] = now
	return true
}

func severity(status string) string {
	if status == threat.StatusMalicious {
		return "critical"
	}
	return "medium"
}

// attachFilter, sokete "IPv4 + UDP + (src|dst) port 53, fragment değil"
// klasik BPF programını takar. SOCK_DGRAM'de ofsetler ağ katmanından başlar.
func attachFilter(fd int) error {
	prog := []bpf.Instruction{
		bpf.LoadAbsolute{Off: 0, Size: 1},                           // 0: versiyon+IHL
		bpf.ALUOpConstant{Op: bpf.ALUOpShiftRight, Val: 4},          // 1: A >>= 4
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 4, SkipFalse: 10},      // 2: IPv4 değilse at
		bpf.LoadAbsolute{Off: 9, Size: 1},                           // 3: protokol
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipFalse: 8},      // 4: UDP değilse at
		bpf.LoadAbsolute{Off: 6, Size: 2},                           // 5: fragment alanı
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 6}, // 6: parçaysa at
		bpf.LoadMemShift{Off: 0},                                    // 7: X = IHL*4
		bpf.LoadIndirect{Off: 0, Size: 2},                           // 8: kaynak port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipTrue: 2},       // 9: 53 → kabul
		bpf.LoadIndirect{Off: 2, Size: 2},                           // 10: hedef port
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 53, SkipFalse: 1},      // 11: 53 değilse at
		bpf.RetConstant{Val: 0x40000},                               // 12: kabul
		bpf.RetConstant{Val: 0},                                     // 13: at
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return err
	}
	filters := make([]unix.SockFilter, len(raw))
	for i, ins := range raw {
		filters[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(filters)), Filter: &filters[0]})
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
