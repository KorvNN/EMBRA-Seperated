// internal/collector/execmon/watchlist.go
//
// openat izleme listesi. Kernel tarafı yalnız kaba prefix filtresi
// uygular (/etc/, /root/, /boot/, cron, ~/.ssh); hangi erişimin
// raporlanacağı ve severity'si burada belirlenir. Kural: okuması normal
// olan dosyalar (passwd, group...) yalnız yazma niyetinde raporlanır,
// gizli veriler (shadow, ssh anahtarları) okumada da raporlanır.
package execmon

import (
	"encoding/binary"
	"strings"
)

// open(2) flag'leri (x86-64).
const (
	oAccMode = 0x3
	oRdonly  = 0x0
	oWronly  = 0x1
	oRdwr    = 0x2
	oCreat   = 0x40
	oTrunc   = 0x200
)

type watchRule struct {
	prefix  string
	readSev string // "" → salt okuma raporlanmaz, yalnız yazma niyeti
}

// Sıra önemli: ilk eşleşen kural kazanır (özel → genel).
var watchlist = []watchRule{
	{"/etc/shadow", "critical"},
	{"/etc/gshadow", "critical"},
	{"/etc/sudoers", "high"}, // sudoers ve sudoers.d/ birlikte
	{"/etc/ssh/", "medium"},
	{"/etc/pam.d/", "medium"},
	{"/etc/cron", "medium"}, // crontab, cron.d/, cron.daily/ ...
	{"/var/spool/cron", "medium"},
	// Kalıcılık yolları: okuması normaldir (sistem başlarken okur), yalnız
	// YAZIM kalıcılık kurma niyetidir — bu yüzden readSev "".
	{"/etc/systemd/", ""},   // servis/timer birimi ekleme (T1543.002)
	{"/etc/profile.d/", ""}, // giriş kabuğu betiği (T1546.004)
	{"/etc/rc.local", ""},   // açılış betiği (T1037.004)
	{"/etc/passwd", ""},     // NSS her kullanıcı sorgusunda okur — okuma gürültü
	{"/etc/group", ""},
	{"/etc/login.defs", ""},
	{"/boot/", ""},
}

var sevUp = map[string]string{
	"":         "high",
	"low":      "medium",
	"medium":   "high",
	"high":     "critical",
	"critical": "critical",
}

// writeIntent, open flag'lerinin dosyayı değiştirme niyeti taşıyıp
// taşımadığını söyler.
func writeIntent(flags uint32) bool {
	return flags&oAccMode != oRdonly || flags&(oCreat|oTrunc) != 0
}

// decodeOpenHowFlags, openat2'nin kullanıcı alanındaki struct open_how
// değerinden ilk u64 flags alanını çözer. Kernel tarafındaki okumanın Go
// aynasıdır; kısa buffer geçersizdir, syscall flag'leri alt 32 bitte tutulur.
func decodeOpenHowFlags(how []byte) (uint32, bool) {
	if len(how) < 8 {
		return 0, false
	}
	return uint32(binary.LittleEndian.Uint64(how[:8])), true
}

// accessLabel, flag'leri frontend'in çevirebileceği makine-okur etikete çevirir.
func accessLabel(flags uint32) string {
	var s string
	switch flags & oAccMode {
	case oWronly:
		s = "write"
	case oRdwr:
		s = "read-write"
	default:
		s = "read"
	}
	if flags&oCreat != 0 {
		s += "+create"
	}
	if flags&oTrunc != 0 {
		s += "+truncate"
	}
	return s
}

// classifyOpen, yolun raporlanıp raporlanmayacağını ve severity'sini
// döndürür. ok=false ise event üretilmez.
func classifyOpen(path string, flags uint32) (severity string, ok bool) {
	_, severity, ok = classifyOpenPolicy(path, flags)
	return severity, ok
}

func classifyOpenPolicy(path string, flags uint32) (qualifier, severity string, ok bool) {
	write := writeIntent(flags)

	// /etc/ld.so.preload yazımı = sistem geneli kütüphane enjeksiyonu
	// (LD_PRELOAD rootkit kalıcılığı). Okumayı loader HER exec'te yapar —
	// yalnız yazım raporlanır, kritiktir.
	if path == "/etc/ld.so.preload" {
		if write {
			return "/etc/ld.so.preload", "critical", true
		}
		return "", "", false
	}

	// SSH anahtar dizinleri: okuma bile anahtar hırsızlığı olabilir.
	if strings.Contains(path, "/.ssh/") {
		if write {
			return "/.ssh/", "critical", true
		}
		return "/.ssh/", "high", true
	}

	for _, r := range watchlist {
		if strings.HasPrefix(path, r.prefix) {
			if write {
				return r.prefix, sevUp[r.readSev], true
			}
			if r.readSev == "" {
				return "", "", false
			}
			return r.prefix, r.readSev, true
		}
	}

	// Liste dışı ama /etc veya /boot altına yazma: config değişikliği.
	if write && (strings.HasPrefix(path, "/etc/") || strings.HasPrefix(path, "/boot/")) {
		qualifier := "/etc/*"
		if strings.HasPrefix(path, "/boot/") {
			qualifier = "/boot/*"
		}
		return qualifier, "medium", true
	}
	return "", "", false
}

// fileTechnique, izlenen bir dosya erişimini erişim yönüne göre MITRE ATT&CK
// tekniğine eşler. Eşleşme yoksa "" döner (etiketsiz event).
func fileTechnique(path string, write bool) string {
	switch {
	case strings.HasPrefix(path, "/etc/shadow"), strings.HasPrefix(path, "/etc/gshadow"):
		if write {
			return "T1136" // hesap oluşturma/değiştirme
		}
		return "T1003.008" // /etc/shadow dökümü (kimlik bilgisi hırsızlığı)
	case strings.Contains(path, "/.ssh/authorized_keys"):
		return "T1098.004" // SSH authorized_keys ile kalıcılık
	case strings.Contains(path, "/.ssh/"):
		if !write {
			return "T1552.004" // özel anahtar okuma
		}
		return "T1098.004"
	case path == "/etc/ld.so.preload":
		return "T1574.006" // dinamik linker hijack (LD_PRELOAD)
	case strings.HasPrefix(path, "/etc/sudoers"):
		return "T1548.003" // sudo yapılandırması
	case strings.HasPrefix(path, "/etc/cron"), strings.HasPrefix(path, "/var/spool/cron"):
		return "T1053.003" // cron ile zamanlanmış görev
	case strings.HasPrefix(path, "/etc/systemd/"):
		return "T1543.002" // systemd servisi
	case strings.HasPrefix(path, "/etc/profile.d/"):
		return "T1546.004" // giriş kabuğu yapılandırması
	case strings.HasPrefix(path, "/etc/rc.local"):
		return "T1037.004" // rc betiği ile başlangıç
	case strings.HasPrefix(path, "/etc/pam.d/"):
		return "T1556.003" // PAM manipülasyonu
	}
	return ""
}
