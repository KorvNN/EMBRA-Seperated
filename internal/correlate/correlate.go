// internal/correlate/correlate.go
//
// Korelasyon katmanı: tek-event Sigma kurallarının göremediği ÇOK ADIMLI
// saldırı desenlerini yakalar — aynı sürecin (veya ebeveyn-çocuk zincirinin)
// kısa zaman penceresi içindeki event dizilerine bakar.
//
// Kurallar (kod içinde, Sigma değil — Sigma tek event değerlendirir):
//   - fileless_exec: memfd_create sonrası memfd/fd yolundan exec
//     (diske dosya yazmadan kod çalıştırma) → critical [T1620]
//   - revshell: kabuk exec'i sonrası aynı sürecin dışa bağlantısı
//     (bash /dev/tcp deseni) VEYA dışa bağlanan ağ aracının (nc, socat,
//     python...) hemen ardından kabuk çocuğu başlatması (nc -e deseni) → high [T1059.004]
//   - privesc_shell: root olmayan bir sürecin root'a yükselmesi (setuid 0)
//     ardından kabuk açması — sömürü sonrası kök kabuk deseni → high [T1068]
//   - rootkit_evasion: gizli yetenek yüklemesi (kernel modülü / eBPF / ham
//     soket) ardından log yolunda silme — rootkit + iz temizleme → critical [T1014]
//   - data_destruction: aynı sürecin toplu silme eşiğini aşması ve izlenen
//     yolda silme yapması — wiper / anti-forensics → critical [T1485]
//   - cred_exfil: kimlik-bilgisi dosyası okuma (shadow / ssh özel anahtar)
//     ardından dış bağlantı — kimlik bilgisi sızdırma → high [T1552]
//   - download_exec: curl/wget dış bağlantısından sonra aynı shell altında
//     /tmp, /var/tmp veya /dev/shm payload yürütme → high [T1105]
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
	// Tek-satır ters kabuk için kötüye kullanılan yorumlayıcılar.
	"awk": {}, "gawk": {}, "mawk": {}, "tclsh": {}, "expect": {}, "rlwrap": {},
}

// Downloader'lar: dış bağlantıdan sonra aynı shell'in geçici dizinden bir
// payload yürütmesi sıralı download→execute zinciridir.
var downloaders = map[string]struct{}{
	"curl": {}, "wget": {},
}

// Meşru yetki-yükseltme yardımcıları: root'a geçip iş yapmaları normaldir,
// privesc zincirinde sayılmaz (aksi halde her sudo/su yanlış pozitif olur).
var privHelpers = map[string]struct{}{
	"sudo": {}, "su": {}, "pkexec": {}, "doas": {}, "newgrp": {}, "sg": {},
	"login": {}, "sshd": {}, "systemd": {}, "cron": {}, "crond": {}, "polkitd": {},
	"gdm": {}, "gdm-session-wor": {}, "lightdm": {}, "sddm": {},
}

// Log/denetim yolları: burada silme = anti-forensics şüphesi.
var logDirs = []string{"/var/log", "/var/audit", "/run/log"}

// Kimlik-bilgisi OKUMA teknikleri (file_open etiketinden): exfil zincirini
// tetikler. Yazma teknikleri (T1098/T1136) burada değildir — okuma sızdırmadır.
var credReadTechniques = map[string]struct{}{
	"T1003.008": {}, // /etc/shadow dökümü
	"T1552.004": {}, // ssh özel anahtar okuma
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
	name      string
	candidate string
	t         time.Time
}

type credRec struct {
	what      string // okunan kimlik-bilgisi dosyası (mesaj için)
	candidate string
	t         time.Time
}

type escalationRec struct {
	candidate string
	t         time.Time
}

type downloadRec struct {
	pid  uint32
	tool string
	dst  string
	t    time.Time
}

type stealthRec struct {
	at        time.Time
	what      string
	candidate string
}

type destructionRec struct {
	massDeleteAt    time.Time
	unlinkAt        time.Time
	path            string
	unlinkCandidate string
}

// Correlator, bus'tan gelen event'leri izleyip zincir alarmları yayınlar.
type Correlator struct {
	publish func(*event.Event)
	window  time.Duration
	now     func() time.Time // testlerde sahte saat

	mu          sync.Mutex
	memfd       map[uint32]memfdRec       // pid → son memfd_create (adıyla)
	shellExec   map[uint32]time.Time      // pid → kabuk exec zamanı
	conn        map[uint32]connRec        // pid → son dış (loopback olmayan) bağlantı
	lineage     map[uint32]procRec        // pid → exec kimliği (soyağacı)
	escalated   map[uint32]escalationRec  // pid → root'a yetki yükseltme anı (privesc zinciri)
	credRead    map[uint32]credRec        // pid → son kimlik-bilgisi dosyası okuma (exfil zinciri)
	download    map[uint32]downloadRec    // shell/tool PID → son downloader bağlantısı
	stealth     map[uint32]stealthRec     // pid → son gizli-yetenek yüklemesi (rootkit zinciri)
	destruction map[uint32]destructionRec // pid → mass_delete / izlenen-yol silme adımları
	emitted     map[string]time.Time      // alarm tekilleştirme
	lastPrune   time.Time
}

// New, verilen pencereyle bir Correlator döndürür. window <= 0 ise
// varsayılan kullanılır.
func New(window time.Duration, publish func(*event.Event)) *Correlator {
	if window <= 0 {
		window = defaultWindow
	}
	return &Correlator{
		publish:     publish,
		window:      window,
		now:         time.Now,
		memfd:       map[uint32]memfdRec{},
		shellExec:   map[uint32]time.Time{},
		conn:        map[uint32]connRec{},
		lineage:     map[uint32]procRec{},
		escalated:   map[uint32]escalationRec{},
		credRead:    map[uint32]credRec{},
		download:    map[uint32]downloadRec{},
		stealth:     map[uint32]stealthRec{},
		destruction: map[uint32]destructionRec{},
		emitted:     map[string]time.Time{},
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
	// Outcome taşıyan syscall olaylarında yalnız gerçekleşmiş eylem zincir
	// state'ini günceller veya tamamlar. Outcome taşımayan yaşam-döngüsü ve ağ
	// olaylarının mevcut korelasyon davranışı değişmez.
	if outcome, ok := ev.Fields["outcome"]; ok && outcome != "success" {
		return
	}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)

	switch ev.Type {
	case event.TypeMemfd:
		c.memfd[ev.PID] = memfdRec{name: ev.Fields["name"], candidate: candidateKey(ev), t: now}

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
		memfdCandidate := ""
		fileless := strings.Contains(ev.Binary, "memfd:")
		if !fileless && isProcFdPath(ev.Binary) {
			memfdCandidate, fileless = c.recentMemfdLocked(ev, now)
		}
		if fileless {
			key := fmt.Sprintf("fileless|%d", ev.PID)
			if c.shouldEmitLocked(key, now) {
				c.alertLocked(ev, "fileless_exec", "critical", "T1620",
					"Dosyasız yürütme: memfd üzerinden exec — "+ev.Binary, memfdCandidate)
			}
			return
		}

		// Downloader bağlantısından sonra aynı shell altında geçici dizinden
		// payload yürütme. Yaşam-boyu syscall kümesinin aksine sıra, parent
		// ilişkisi, zaman penceresi ve şüpheli hedef yol birlikte aranır.
		if dr, ok := c.recentDownloadLocked(ev, now); ok && isSuspiciousExec(ev) {
			key := fmt.Sprintf("downloadexec|%d", ev.PPID)
			if c.shouldEmitLocked(key, now) {
				c.alertLocked(ev, "download_exec", "high", "T1105", fmt.Sprintf(
					"İndir-çalıştır zinciri: %s → %s bağlantısından sonra geçici dizinden yürütme — %s (%s)",
					dr.tool, dr.dst, execTarget(ev), c.chainLocked(ev.PID)))
			}
			delete(c.download, dr.pid)
			delete(c.download, ev.PPID)
		}

		if _, isShell := shells[base]; !isShell {
			// Kabuk başka görüntüye exec oldu (sh -c "exec node ..." aynı
			// PID'de kalır) — artık kabuk değil, kaydı düşür ki sonraki
			// bağlantısı ters kabuk sanılmasın.
			delete(c.shellExec, ev.PID)
		} else {
			c.shellExec[ev.PID] = now
			// Yetki yükseltme sonrası kabuk: süreç (veya ebeveyni) az önce
			// root'a yükseldi ve şimdi kabuk açıyor — sömürü sonrası kök
			// kabuk deseni. Meşru sudo/su bu kaydı hiç oluşturmaz (allowlist).
			if escalationCandidate, recent := c.recentEscalationLocked(ev, now); recent {
				key := fmt.Sprintf("privesc|%d", ev.PID)
				if c.shouldEmitLocked(key, now) {
					c.alertLocked(ev, "privesc_shell", "high", "T1068", fmt.Sprintf(
						"Yetki yükseltme sonrası kabuk: root'a yükseldikten sonra %s başlatıldı (%s)",
						base, c.chainLocked(ev.PID)), escalationCandidate)
				}
			}
			// nc -e deseni: dışa bağlanan ağ aracı kabuk çocuğu başlattı.
			if pc, ok := c.conn[ev.PPID]; ok && now.Sub(pc.t) <= c.window {
				if parent, ok := c.lineage[ev.PPID]; ok {
					if _, tool := netTools[path.Base(parent.binary)]; tool {
						key := fmt.Sprintf("revshell|%d", ev.PPID)
						if c.shouldEmitLocked(key, now) {
							c.alertLocked(ev, "revshell", "high", "T1059.004", fmt.Sprintf(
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
		// curl/wget dış bağlantısı: aynı sürecin doğrudan exec'i veya aynı
		// shell'in sonraki çocuğu için download→execute başlangıcı.
		if rec, ok := c.lineage[ev.PID]; ok {
			if _, downloader := downloaders[path.Base(rec.binary)]; downloader {
				dr := downloadRec{pid: ev.PID, tool: path.Base(rec.binary), dst: dst, t: now}
				c.download[ev.PID] = dr
				if rec.ppid != 0 {
					c.download[rec.ppid] = dr
				}
			}
		}
		// Kimlik bilgisi sızdırma: az önce shadow/ssh-key okuyan süreç
		// dışarı bağlanıyor. Bağlantının hedefi dış servise gönderilmez;
		// yalnız yerel korelasyon.
		if cr, ok := c.credRead[ev.PID]; ok && now.Sub(cr.t) <= c.window {
			key := fmt.Sprintf("credexfil|%d", ev.PID)
			if c.shouldEmitLocked(key, now) {
				c.alertLocked(ev, "cred_exfil", "high", "T1552", fmt.Sprintf(
					"Kimlik bilgisi sızdırma: %s okundu, ardından dışa bağlantı — %s:%s (%s)",
					cr.what, dst, ev.Fields["dst_port"], c.chainLocked(ev.PID)), cr.candidate)
			}
		}
		// bash /dev/tcp deseni: kabuk sürecinin KENDİSİ dışa bağlandı
		// (curl/wget gibi araçlar ayrı PID'dir, buraya düşmez).
		if st, ok := c.shellExec[ev.PID]; ok && now.Sub(st) <= c.window {
			key := fmt.Sprintf("revshell|%d", ev.PID)
			if c.shouldEmitLocked(key, now) {
				c.alertLocked(ev, "revshell", "high", "T1059.004", fmt.Sprintf(
					"Ters kabuk şüphesi: kabuk süreci dışa bağlandı — %s:%s (%s)",
					dst, ev.Fields["dst_port"], c.chainLocked(ev.PID)))
			}
		}

	case event.TypeFileOpen:
		// Kimlik-bilgisi dosyası okuma (shadow dökümü / ssh özel anahtar) —
		// exfil zincirinin ilk adımı olarak kaydedilir.
		if _, cred := credReadTechniques[ev.Fields["technique"]]; cred {
			c.credRead[ev.PID] = credRec{what: ev.Fields["path"], candidate: candidateKey(ev), t: now}
		}

	case event.TypeSetID:
		// root'a yetki yükseltme (collector T1548.001 etiketi taşır). Meşru
		// yükseltme yardımcıları (sudo/su/pkexec...) hariç, privesc zinciri
		// için kaydı tut — takip eden kabuk exec'i alarm üretir.
		if ev.Fields["technique"] == "T1548.001" {
			if _, helper := privHelpers[ev.Comm]; !helper {
				c.escalated[ev.PID] = escalationRec{candidate: candidateKey(ev), t: now}
			}
		}

	case event.TypeModule, event.TypeBPF, event.TypeRawSock:
		// Gizli yetenek yüklemesi — iz temizleme zincirinin ilk adımı.
		c.stealth[ev.PID] = stealthRec{at: now, what: stealthLabel(ev.Type), candidate: candidateKey(ev)}

	case event.TypeUnlink:
		// Aynı süreçte izlenen log yolunda silme + yakın zamanda
		// gizli-yetenek yüklemesi = rootkit + anti-forensics. İkisi de tek
		// başına nadir; pencere içinde birlikte görülmeleri güçlü sinyaldir.
		if st, ok := c.stealth[ev.PID]; ok && isLogPath(ev.Fields["path"]) && now.Sub(st.at) <= c.window {
			key := fmt.Sprintf("evasion|%d", ev.PID)
			if c.shouldEmitLocked(key, now) {
				c.alertLocked(ev, "rootkit_evasion", "critical", "T1014", fmt.Sprintf(
					"Rootkit + iz temizleme: %s sonrası log yolunda silme — %s",
					st.what, ev.Fields["path"]), st.candidate)
			}
		}
		// Toplu silme sayacı ile izlenen-yoldaki somut silme aynı süreçte
		// birleşirse wiper/anti-forensics zinciri tamamlanır. Unlink önce
		// gelmişse mass_delete kolu aynı kaydı ters yönde tamamlar.
		dr := c.destruction[ev.PID]
		dr.unlinkAt, dr.path, dr.unlinkCandidate = now, ev.Fields["path"], candidateKey(ev)
		c.destruction[ev.PID] = dr
		c.emitDestructionLocked(ev, dr, now)

	case event.TypeMassDelete:
		dr := c.destruction[ev.PID]
		dr.massDeleteAt = now
		c.destruction[ev.PID] = dr
		c.emitDestructionLocked(ev, dr, now)

	case event.TypeProcessExit:
		// Süreç bitti: durum tabloları temizlenir. Soyağacı kalır (çocuğun
		// zincir metni için gerekebilir), TTL budaması onu toparlar.
		delete(c.memfd, ev.PID)
		delete(c.shellExec, ev.PID)
		delete(c.conn, ev.PID)
		delete(c.escalated, ev.PID)
		delete(c.credRead, ev.PID)
		delete(c.download, ev.PID)
		delete(c.stealth, ev.PID)
		delete(c.destruction, ev.PID)
	}
}

// emitDestructionLocked, iki yönlü data-destruction adımları pencere içinde
// tamamlandıysa alarmı tekilleştirerek yayınlar.
func (c *Correlator) emitDestructionLocked(src *event.Event, dr destructionRec, now time.Time) {
	if dr.massDeleteAt.IsZero() || dr.unlinkAt.IsZero() ||
		absDuration(dr.massDeleteAt.Sub(dr.unlinkAt)) > c.window {
		return
	}
	key := fmt.Sprintf("destruction|%d", src.PID)
	if c.shouldEmitLocked(key, now) {
		c.alertLocked(src, "data_destruction", "critical", "T1485", fmt.Sprintf(
			"Toplu dosya imhası + izlenen yolda silme (wiper/anti-forensics): %s (%s)",
			dr.path, c.chainLocked(src.PID)), dr.unlinkCandidate)
	}
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// alertLocked, zincir alarmını yayınlar (kilit tutulurken çağrılır; publish
// bus'a gider, bus bloklamaz).
func (c *Correlator) alertLocked(src *event.Event, name, severity, technique, msg string, contributors ...string) {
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
	if technique != "" {
		ev.Fields["technique"] = technique
	}
	if keys := correlationVetoKeys(src, contributors...); len(keys) > 0 {
		ev.Fields["veto_keys"] = strings.Join(keys, ",")
	}
	if c.publish != nil {
		c.publish(ev)
	}
}

// recentEscalationLocked, sürecin veya ebeveyninin pencere içinde root'a
// yükselip yükselmediğine bakar (privesc zinciri).
func (c *Correlator) recentEscalationLocked(ev *event.Event, now time.Time) (string, bool) {
	if rec, ok := c.escalated[ev.PID]; ok && now.Sub(rec.t) <= c.window {
		return rec.candidate, true
	}
	if rec, ok := c.escalated[ev.PPID]; ok && now.Sub(rec.t) <= c.window {
		return rec.candidate, true
	}
	return "", false
}

// stealthLabel, gizli-yetenek event tipini insan-okur etikete çevirir.
func stealthLabel(typ string) string {
	switch typ {
	case event.TypeModule:
		return "kernel modülü yükleme"
	case event.TypeBPF:
		return "eBPF program yükleme"
	case event.TypeRawSock:
		return "ham soket açma"
	default:
		return "gizli yetenek yüklemesi"
	}
}

// isLogPath, yolun bir log/denetim dizininde olup olmadığını söyler.
func isLogPath(p string) bool {
	for _, d := range logDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	// Oturum/denetim kayıt dosyaları (dizinden bağımsız).
	return strings.Contains(p, "wtmp") || strings.Contains(p, "btmp") ||
		strings.Contains(p, "lastlog") || strings.Contains(p, "audit")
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
	for pid, rec := range c.escalated {
		if now.Sub(rec.t) > c.window {
			delete(c.escalated, pid)
		}
	}
	for pid, r := range c.credRead {
		if now.Sub(r.t) > c.window {
			delete(c.credRead, pid)
		}
	}
	for pid, r := range c.download {
		if now.Sub(r.t) > c.window {
			delete(c.download, pid)
		}
	}
	for pid, r := range c.stealth {
		if now.Sub(r.at) > c.window {
			delete(c.stealth, pid)
		}
	}
	for pid, r := range c.destruction {
		if !r.massDeleteAt.IsZero() && now.Sub(r.massDeleteAt) > c.window {
			r.massDeleteAt = time.Time{}
		}
		if !r.unlinkAt.IsZero() && now.Sub(r.unlinkAt) > c.window {
			r.unlinkAt = time.Time{}
			r.path = ""
			r.unlinkCandidate = ""
		}
		if r.massDeleteAt.IsZero() && r.unlinkAt.IsZero() {
			delete(c.destruction, pid)
		} else {
			c.destruction[pid] = r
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
func (c *Correlator) recentMemfdLocked(ev *event.Event, now time.Time) (string, bool) {
	if r, ok := c.memfd[ev.PID]; ok && now.Sub(r.t) <= c.window {
		return r.candidate, true
	}
	if r, ok := c.memfd[ev.PPID]; ok && now.Sub(r.t) <= c.window && r.name != systemdExecutorMemfd {
		return r.candidate, true
	}
	return "", false
}

func candidateKey(ev *event.Event) string {
	if ev == nil || ev.Fields == nil {
		return ""
	}
	return strings.TrimSpace(ev.Fields["candidate_key"])
}

func correlationVetoKeys(src *event.Event, contributors ...string) []string {
	seen := map[string]struct{}{}
	keys := make([]string, 0, len(contributors)+1)
	add := func(key string) {
		key = strings.TrimSpace(key)
		if key == "" {
			return
		}
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	for _, key := range contributors {
		add(key)
	}
	add(candidateKey(src))
	return keys
}

// recentDownloadLocked, exec'in kendisi veya parent shell'i için yakın bir
// downloader bağlantısı döndürür.
func (c *Correlator) recentDownloadLocked(ev *event.Event, now time.Time) (downloadRec, bool) {
	if r, ok := c.download[ev.PID]; ok && now.Sub(r.t) <= c.window {
		return r, true
	}
	if r, ok := c.download[ev.PPID]; ok && now.Sub(r.t) <= c.window {
		return r, true
	}
	return downloadRec{}, false
}

func execTarget(ev *event.Event) string {
	if ev.Binary != "" {
		return ev.Binary
	}
	return ev.Message
}

// isSuspiciousExec, geçici/yazılabilir dizinden yürütme kanıtını binary yolu
// veya yakalanan komut satırında arar.
func isSuspiciousExec(ev *event.Event) bool {
	target := ev.Binary + " " + ev.Message
	for _, prefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.Contains(target, prefix) {
			return true
		}
	}
	return false
}

// isLoopback, hedef IP loopback ise true döner (yerel trafik zincir sayılmaz).
func isLoopback(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.IsLoopback()
}
