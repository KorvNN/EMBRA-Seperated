// internal/correlate/correlate.go
//
// Korelasyon katmanı: tek-event Sigma kurallarının göremediği ÇOK ADIMLI
// saldırı desenlerini yakalar — aynı sürecin (veya ebeveyn-çocuk zincirinin)
// kısa zaman penceresi içindeki event dizilerine bakar.
//
// Kurallar (kod içinde, Sigma değil — Sigma tek event değerlendirir):
//   - fileless_exec: memfd_create sonrası memfd/fd yolundan exec
//     (diske dosya yazmadan kod çalıştırma) → critical
//   - revshell: kabuk exec'i sonrası aynı sürecin dışa bağlantısı
//     (bash /dev/tcp deseni) VEYA dışa bağlanan ağ aracının (nc, socat,
//     python...) hemen ardından kabuk çocuğu başlatması (nc -e deseni) → high
//
// Soyağacı: her exec kaydedilir; alarm mesajına "bash → nc → sh" zinciri
// eklenir ki analist tek bakışta bağlamı görsün.
package correlate

import (
	"fmt"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	"embra/internal/event"
)

// Pencereler: zincir adımları arasındaki azami süre. Ters kabuk adımları
// pratikte saniyeler içinde gerçekleşir; geniş pencere yanlış pozitif üretir.
const (
	defaultWindow = 30 * time.Second
	dedupWindow   = 2 * time.Minute // aynı zincir alarmı bu aralıkta bir kez
)

// Kabuklar: kendisi dışa bağlantı açması beklenmeyen süreçler.
var shells = map[string]struct{}{
	"sh": {}, "bash": {}, "dash": {}, "zsh": {}, "ash": {}, "ksh": {}, "fish": {},
}

// Ağ araçları / yorumlayıcılar: dışa bağlanıp hemen kabuk spawn etmesi
// ters kabuk göstergesi olan süreçler. Tarayıcı gibi sürekli bağlanan ama
// meşru sebeple kabuk açabilen süreçler bilerek LİSTEDE DEĞİL.
var netTools = map[string]struct{}{
	"nc": {}, "ncat": {}, "netcat": {}, "socat": {},
	"python": {}, "python3": {}, "perl": {}, "php": {}, "ruby": {}, "node": {},
	"lua": {}, "openssl": {}, "telnet": {},
}

type procRec struct {
	binary string
	ppid   uint32
	t      time.Time
}

type connRec struct {
	dst string
	t   time.Time
}

type memfdRec struct {
	name string
	t    time.Time
}

// Correlator, bus'tan gelen event'leri izleyip zincir alarmları yayınlar.
type Correlator struct {
	publish func(*event.Event)
	window  time.Duration
	now     func() time.Time // testlerde sahte saat

	mu        sync.Mutex
	memfd     map[uint32]memfdRec  // pid → son memfd_create (adıyla)
	shellExec map[uint32]time.Time // pid → kabuk exec zamanı
	conn      map[uint32]connRec   // pid → son dış (loopback olmayan) bağlantı
	lineage   map[uint32]procRec   // pid → exec kimliği (soyağacı)
	emitted   map[string]time.Time // alarm tekilleştirme
	lastPrune time.Time
}

// New, verilen pencereyle bir Correlator döndürür. window <= 0 ise
// varsayılan kullanılır.
func New(window time.Duration, publish func(*event.Event)) *Correlator {
	if window <= 0 {
		window = defaultWindow
	}
	return &Correlator{
		publish:   publish,
		window:    window,
		now:       time.Now,
		memfd:     map[uint32]memfdRec{},
		shellExec: map[uint32]time.Time{},
		conn:      map[uint32]connRec{},
		lineage:   map[uint32]procRec{},
		emitted:   map[string]time.Time{},
	}
}

// Run, abone kanalını kapanana dek okur (main.go'da goroutine).
func (c *Correlator) Run(events <-chan *event.Event) {
	for ev := range events {
		c.Handle(ev)
	}
}

// Handle, tek bir event'i durum tablolarına işler ve zincir tamamlanıyorsa
// alarm yayınlar. Test edilebilirlik için dışa açıktır.
func (c *Correlator) Handle(ev *event.Event) {
	if ev.Type == event.TypeAlert {
		return // kendi çıktımız / diğer motorların alarmı
	}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)

	switch ev.Type {
	case event.TypeMemfd:
		c.memfd[ev.PID] = memfdRec{name: ev.Fields["name"], t: now}

	case event.TypeProcessExec:
		c.lineage[ev.PID] = procRec{binary: ev.Binary, ppid: ev.PPID, t: now}
		base := path.Base(ev.Binary)

		// Dosyasız yürütme. İki kanıt seviyesi:
		//   - "memfd:" adı taşıyan yol → tek başına yeterli (meşru exec'te
		//     görülmez), her zaman alarm.
		//   - /proc/*/fd/* yolu → tek başına YETMEZ: systemd her servisi
		//     /proc/self/fd/N ile başlatır (systemd-executor). Ancak aynı
		//     sürecin (veya ebeveyninin) pencere içinde memfd_create'i
		//     varsa zincir tamamlanır.
		if strings.Contains(ev.Binary, "memfd:") || (isProcFdPath(ev.Binary) && c.recentMemfdLocked(ev, now)) {
			key := fmt.Sprintf("fileless|%d", ev.PID)
			if c.shouldEmitLocked(key, now) {
				c.alertLocked(ev, "fileless_exec", "critical",
					"Dosyasız yürütme: memfd üzerinden exec — "+ev.Binary)
			}
			return
		}

		if _, isShell := shells[base]; !isShell {
			// Kabuk başka görüntüye exec oldu (sh -c "exec node ..." aynı
			// PID'de kalır) — artık kabuk değil, kaydı düşür ki sonraki
			// bağlantısı ters kabuk sanılmasın.
			delete(c.shellExec, ev.PID)
		} else {
			c.shellExec[ev.PID] = now
			// nc -e deseni: dışa bağlanan ağ aracı kabuk çocuğu başlattı.
			if pc, ok := c.conn[ev.PPID]; ok && now.Sub(pc.t) <= c.window {
				if parent, ok := c.lineage[ev.PPID]; ok {
					if _, tool := netTools[path.Base(parent.binary)]; tool {
						key := fmt.Sprintf("revshell|%d", ev.PPID)
						if c.shouldEmitLocked(key, now) {
							c.alertLocked(ev, "revshell", "high", fmt.Sprintf(
								"Ters kabuk şüphesi: %s → %s bağlantısı sonrası kabuk başlattı (%s)",
								path.Base(parent.binary), pc.dst, c.chainLocked(ev.PID)))
						}
					}
				}
			}
		}

	case event.TypeNetConnect:
		dst := ev.Fields["dst_ip"]
		if isLoopback(dst) {
			return
		}
		c.conn[ev.PID] = connRec{dst: dst, t: now}
		// bash /dev/tcp deseni: kabuk sürecinin KENDİSİ dışa bağlandı
		// (curl/wget gibi araçlar ayrı PID'dir, buraya düşmez).
		if st, ok := c.shellExec[ev.PID]; ok && now.Sub(st) <= c.window {
			key := fmt.Sprintf("revshell|%d", ev.PID)
			if c.shouldEmitLocked(key, now) {
				c.alertLocked(ev, "revshell", "high", fmt.Sprintf(
					"Ters kabuk şüphesi: kabuk süreci dışa bağlandı — %s:%s (%s)",
					dst, ev.Fields["dst_port"], c.chainLocked(ev.PID)))
			}
		}

	case event.TypeProcessExit:
		// Süreç bitti: durum tabloları temizlenir. Soyağacı kalır (çocuğun
		// zincir metni için gerekebilir), TTL budaması onu toparlar.
		delete(c.memfd, ev.PID)
		delete(c.shellExec, ev.PID)
		delete(c.conn, ev.PID)
	}
}

// alertLocked, zincir alarmını yayınlar (kilit tutulurken çağrılır; publish
// bus'a gider, bus bloklamaz).
func (c *Correlator) alertLocked(src *event.Event, name, severity, msg string) {
	ev := event.New(event.SourceEmbra, event.TypeAlert)
	ev.PID = src.PID
	ev.PPID = src.PPID
	ev.Comm = src.Comm
	ev.Binary = src.Binary
	ev.User = src.User
	ev.Severity = severity
	ev.Message = msg
	ev.Fields = map[string]string{
		"rule_source": "correlation",
		"correlation": name,
		"chain":       c.chainLocked(src.PID),
	}
	if c.publish != nil {
		c.publish(ev)
	}
}

// shouldEmitLocked, aynı zincirin alarmını dedupWindow içinde bir kez geçirir.
func (c *Correlator) shouldEmitLocked(key string, now time.Time) bool {
	if last, ok := c.emitted[key]; ok && now.Sub(last) < dedupWindow {
		return false
	}
	c.emitted[key] = now
	return true
}

// chainLocked, soyağacından "bash → nc → sh" biçiminde zincir metni üretir
// (en fazla 4 halka; döngüye karşı korumalı).
func (c *Correlator) chainLocked(pid uint32) string {
	var parts []string
	seen := map[uint32]struct{}{}
	for i := 0; i < 4; i++ {
		rec, ok := c.lineage[pid]
		if !ok {
			break
		}
		if _, dup := seen[pid]; dup {
			break
		}
		seen[pid] = struct{}{}
		parts = append(parts, path.Base(rec.binary))
		pid = rec.ppid
	}
	// Kök en solda okunur: ters çevir.
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, " → ")
}

// pruneLocked, pencereyi aşmış kayıtları düzenli aralıklarla temizler.
func (c *Correlator) pruneLocked(now time.Time) {
	if now.Sub(c.lastPrune) < c.window {
		return
	}
	c.lastPrune = now
	for pid, r := range c.memfd {
		if now.Sub(r.t) > c.window {
			delete(c.memfd, pid)
		}
	}
	for pid, t := range c.shellExec {
		if now.Sub(t) > c.window {
			delete(c.shellExec, pid)
		}
	}
	for pid, r := range c.conn {
		if now.Sub(r.t) > c.window {
			delete(c.conn, pid)
		}
	}
	// Soyağacı zincir metni için biraz daha uzun yaşar.
	for pid, r := range c.lineage {
		if now.Sub(r.t) > 10*c.window {
			delete(c.lineage, pid)
		}
	}
	for key, t := range c.emitted {
		if now.Sub(t) > dedupWindow {
			delete(c.emitted, key)
		}
	}
}

// isProcFdPath, /proc/*/fd/* üzerinden exec'i (fexecve) yakalar.
func isProcFdPath(p string) bool {
	return strings.HasPrefix(p, "/proc/") && strings.Contains(p, "/fd/")
}

// systemd, HER servis başlatmada memfd_create("sd-executor-state") yapıp
// çocuğu /proc/self/fd/N ile exec eder — saldırı zinciriyle aynı şekil.
// Ebeveyn yönünde bu ada istisna tanınır. Bilinçli ödünleşim: saldırgan
// memfd'sine bu adı verip fork+fexecve yaparsa ebeveyn-yönlü kontrolü
// atlatır; aynı süreç içi zincir (asıl yaygın desen) koşulsuz yakalanır.
const systemdExecutorMemfd = "sd-executor-state"

// recentMemfdLocked, sürecin veya ebeveyninin pencere içinde memfd_create
// yapıp yapmadığına bakar.
func (c *Correlator) recentMemfdLocked(ev *event.Event, now time.Time) bool {
	if r, ok := c.memfd[ev.PID]; ok && now.Sub(r.t) <= c.window {
		return true
	}
	if r, ok := c.memfd[ev.PPID]; ok && now.Sub(r.t) <= c.window && r.name != systemdExecutorMemfd {
		return true
	}
	return false
}

// isLoopback, hedef IP loopback ise true döner (yerel trafik zincir sayılmaz).
func isLoopback(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.IsLoopback()
}
