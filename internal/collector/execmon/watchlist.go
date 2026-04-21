// internal/collector/execmon/watchlist.go
//
// openat izleme listesi. Kernel tarafı yalnız kaba prefix filtresi
// uygular (/etc/, /root/, /boot/, cron, ~/.ssh); hangi erişimin
// raporlanacağı ve severity'si burada belirlenir. Kural: okuması normal
// olan dosyalar (passwd, group...) yalnız yazma niyetinde raporlanır,
// gizli veriler (shadow, ssh anahtarları) okumada da raporlanır.
package execmon

import "strings"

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
	{"/etc/passwd", ""}, // NSS her kullanıcı sorgusunda okur — okuma gürültü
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

// accessLabel, flag'leri insan-okur kısa bir etikete çevirir.
func accessLabel(flags uint32) string {
	var s string
	switch flags & oAccMode {
	case oWronly:
		s = "yazma"
	case oRdwr:
		s = "okuma-yazma"
	default:
		s = "okuma"
	}
	if flags&oCreat != 0 {
		s += "+oluşturma"
	}
	if flags&oTrunc != 0 {
		s += "+sıfırlama"
	}
	return s
}

// classifyOpen, yolun raporlanıp raporlanmayacağını ve severity'sini
// döndürür. ok=false ise event üretilmez.
func classifyOpen(path string, flags uint32) (severity string, ok bool) {
	write := writeIntent(flags)

	// SSH anahtar dizinleri: okuma bile anahtar hırsızlığı olabilir.
	if strings.Contains(path, "/.ssh/") {
		if write {
			return "critical", true
		}
		return "high", true
	}

	for _, r := range watchlist {
		if strings.HasPrefix(path, r.prefix) {
			if write {
				return sevUp[r.readSev], true
			}
			if r.readSev == "" {
				return "", false
			}
			return r.readSev, true
		}
	}

	// Liste dışı ama /etc veya /boot altına yazma: config değişikliği.
	if write && (strings.HasPrefix(path, "/etc/") || strings.HasPrefix(path, "/boot/")) {
		return "medium", true
	}
	return "", false
}
