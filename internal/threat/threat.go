// internal/threat/threat.go
//
// IP itibar (reputation) kontrolü. Bilinen zararlı IP adreslerini kaynak
// bazlı tutar ve hızlı LOKAL lookup sağlar — hiçbir bağlantı hedefi dışarı
// gönderilmez. Canlı veri threat-intel feed'inden (internal/threat/feed.go)
// kaynak bazlı gelir; kullanıcı isterse EMBRA_THREATLIST ile kendi listesini
// ekleyebilir.
package threat

import (
	"bufio"
	"net"
	"os"
	"strings"
	"sync"
)

// Tehdit durumu sabitleri (Connection.ThreatStatus alanında kullanılır).
const (
	StatusClean      = "clean"
	StatusMalicious  = "malicious"
	StatusSuspicious = "suspicious"
)

// Kaynak adları: feed yenilenince yalnız kendi kaynağının kayıtları değişir.
const (
	SourceStatic = "static" // EMBRA_THREATLIST kullanıcı dosyası
	SourceFeed   = "feed"   // threat-intel feed (abuse.ch, USOM…)
	SourceDNS    = "dns"    // zararlı domain'in DNS'te çözdüğü IP'ler
)

// EnvOverride: bu ortam değişkeni bir dosya yolu içeriyorsa, o dosyadaki
// IP'ler (kullanıcının kendi statik listesi) yüklenir.
const EnvOverride = "EMBRA_THREATLIST"

// Entry, tek bir zararlı IP kaydıdır.
type Entry struct {
	Status string `json:"status"`         // StatusMalicious / StatusSuspicious
	Note   string `json:"note,omitempty"` // insan-okur bağlam ("Feodo C2: QakBot" gibi)
	Source string `json:"-"`              // SourceStatic / SourceFeed
}

// cidrEntry, bir CIDR bloğu ve onun tehdit kaydıdır (aralık eşleştirme için
// derlenmiş biçim). Tekil IP'ler set'te tutulur; bloklar burada.
type cidrEntry struct {
	net   *net.IPNet
	entry Entry
}

// DB, zararlı IP/domain'lerin thread-safe bir tablosudur. Tekil kayıtlar
// set'te O(1) aranır; CIDR blokları (firehol gibi agregat listeler) cidrs'te
// aralık olarak eşleştirilir.
type DB struct {
	mu    sync.RWMutex
	set   map[string]Entry
	cidrs []cidrEntry
}

// New, boş bir DB döndürür; yalnız EMBRA_THREATLIST ayarlıysa o kullanıcı
// listesini yükler. Zararlı veri asıl olarak feed'den kaynak bazlı gelir.
func New() *DB {
	db := &DB{set: make(map[string]Entry)}
	if path := os.Getenv(EnvOverride); path != "" {
		_ = db.LoadFile(path) // opsiyonel kullanıcı listesi; hata yutulur
	}
	return db
}

// LoadFile, verilen dosyadaki IP'leri DB'ye ekler (her satırda bir IP).
func (d *DB) LoadFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	d.mu.Lock()
	defer d.mu.Unlock()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		d.addLocked(scanner.Text())
	}
	return scanner.Err()
}

// addLocked, tek bir satırı temizleyip geçerliyse statik kaynak olarak ekler.
// Çağıran d.mu kilidini tutmalıdır.
func (d *DB) addLocked(line string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	if net.ParseIP(line) == nil {
		return
	}
	d.set[line] = Entry{Status: StatusMalicious, Source: SourceStatic}
}

// ReplaceSource, verilen kaynağın TÜM kayıtlarını atomik olarak yenileriyle
// değiştirir: feed'den düşen C2'ler (temizlenen sunucular) zararlı kalmaz,
// diğer kaynaklar (kullanıcı listesi / DNS) dokunulmadan kalır. Anahtar bir IP ya da
// domain olabilir; geçersizler atlanır. Eklenen kayıt sayısı döner.
func (d *DB) ReplaceSource(source string, entries map[string]Entry) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, e := range d.set {
		if e.Source == source {
			delete(d.set, k)
		}
	}
	n := 0
	for k, e := range entries {
		if net.ParseIP(k) == nil {
			// IP değil: CIDR bloğu mu, yoksa domain mi?
			if _, _, err := net.ParseCIDR(k); err != nil {
				k = normalizeDomain(k)
				if !validDomain(k) {
					continue
				}
			}
		}
		e.Source = source
		if e.Status == "" {
			e.Status = StatusMalicious
		}
		d.set[k] = e
		n++
	}
	d.rebuildCIDRsLocked()
	return n
}

// rebuildCIDRsLocked, set'teki CIDR anahtarlarını aralık eşleştirme için
// derlenmiş cidrs slice'ına yeniden kurar. Çağıran d.mu (yazma) kilidini tutar.
func (d *DB) rebuildCIDRsLocked() {
	d.cidrs = d.cidrs[:0]
	for k, e := range d.set {
		if !strings.Contains(k, "/") {
			continue
		}
		if _, n, err := net.ParseCIDR(k); err == nil {
			d.cidrs = append(d.cidrs, cidrEntry{net: n, entry: e})
		}
	}
}

// Insert, tek bir kaydı ekler/günceller (dnsmon'un çözümlenen IP'leri
// işaretlemesi için). Feed kaynaklı bir kayıt varsa üzerine yazmaz —
// feed notu (malware ailesi) daha bilgilendiricidir.
func (d *DB) Insert(key string, e Entry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if old, ok := d.set[key]; ok && old.Source != e.Source {
		return
	}
	d.set[key] = e
}

// SnapshotSource, verilen kaynağın tüm kayıtlarının kopyasını döndürür
// (feed'in kısmi turda mevcut veriyi birleştirmesi için).
func (d *DB) SnapshotSource(source string) map[string]Entry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make(map[string]Entry)
	for k, e := range d.set {
		if e.Source == source {
			out[k] = e
		}
	}
	return out
}

// Lookup, bir IP'nin tehdit durumunu döndürür (bilinmiyorsa StatusClean).
// Önce tekil kayıt, sonra CIDR blokları kontrol edilir.
func (d *DB) Lookup(ip string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if e, ok := d.set[ip]; ok {
		return e.Status
	}
	if c := d.matchCIDRLocked(ip); c != nil {
		return c.entry.Status
	}
	return StatusClean
}

// matchCIDRLocked, IP'yi CIDR bloklarıyla eşleştirir (yoksa nil). Çağıran
// d.mu okuma kilidini tutar.
func (d *DB) matchCIDRLocked(ip string) *cidrEntry {
	if len(d.cidrs) == 0 {
		return nil
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil
	}
	for i := range d.cidrs {
		if d.cidrs[i].net.Contains(parsed) {
			return &d.cidrs[i]
		}
	}
	return nil
}

// Note, zararlı bir IP'nin bağlam notunu döndürür (yoksa boş).
func (d *DB) Note(ip string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if e, ok := d.set[ip]; ok {
		return e.Note
	}
	if c := d.matchCIDRLocked(ip); c != nil {
		return c.entry.Note
	}
	return ""
}

// LookupDomain, bir alan adının tehdit durumunu ve notunu döndürür.
// Alt alan adları üst kayıtla eşleşir: listede "evil.com" varsa
// "cdn.evil.com" da yakalanır (soldan etiket düşürerek aranır).
func (d *DB) LookupDomain(name string) (status, note string) {
	name = normalizeDomain(name)
	if name == "" {
		return StatusClean, ""
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	for cand := name; cand != ""; {
		if e, ok := d.set[cand]; ok {
			return e.Status, e.Note
		}
		i := strings.IndexByte(cand, '.')
		if i < 0 {
			break
		}
		cand = cand[i+1:]
		// TLD tek başına aranmaz ("com" kaydı tüm interneti kapsardı).
		if !strings.Contains(cand, ".") {
			break
		}
	}
	return StatusClean, ""
}

// Count, yüklü zararlı kayıt (IP + domain) sayısını döndürür.
func (d *DB) Count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.set)
}

// Counts, IP ve domain kayıtlarını ayrı ayrı sayar.
func (d *DB) Counts() (ips, domains int) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for k := range d.set {
		switch {
		case strings.Contains(k, "/"): // CIDR bloğu — IP uzayı sayılır
			ips++
		case net.ParseIP(k) != nil:
			ips++
		default:
			domains++
		}
	}
	return ips, domains
}

// normalizeDomain, karşılaştırma için alan adını küçük harfe indirir ve
// sondaki noktayı (FQDN gösterimi) kırpar.
func normalizeDomain(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// validDomain, kaba bir alan adı doğrulamasıdır: en az bir nokta, makul
// uzunluk ve izinli karakterler. IDN'ler feed'lerde punycode gelir.
func validDomain(name string) bool {
	if len(name) < 3 || len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	// TLD (son etiket) en az bir harf içermeli: "999.999.1.1" gibi bozuk
	// IP'ler ya da tümü rakam diziler domain sayılmaz.
	tld := name[strings.LastIndex(name, ".")+1:]
	for i := 0; i < len(tld); i++ {
		if tld[i] >= 'a' && tld[i] <= 'z' {
			return true
		}
	}
	return false
}
