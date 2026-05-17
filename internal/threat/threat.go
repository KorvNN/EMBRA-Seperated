// internal/threat/threat.go
//
// IP itibar (reputation) kontrolü. Bilinen zararlı IP adreslerini kaynak
// bazlı tutar ve hızlı LOKAL lookup sağlar — hiçbir bağlantı hedefi dışarı
// gönderilmez. Çekirdek liste binary'ye gömülüdür (go:embed); üstüne
// threat-intel feed'i (internal/threat/feed.go) kaynak bazlı eklenir.
package threat

import (
	"bufio"
	_ "embed"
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
	SourceStatic = "static" // gömülü liste + EMBRA_THREATLIST dosyası
	SourceFeed   = "feed"   // threat-intel feed (abuse.ch)
)

// EnvOverride: bu ortam değişkeni bir dosya yolu içeriyorsa, o dosyadaki
// IP'ler gömülü listenin üzerine eklenir.
const EnvOverride = "EMBRA_THREATLIST"

//go:embed data/blocklist.txt
var embeddedList string

// Entry, tek bir zararlı IP kaydıdır.
type Entry struct {
	Status string `json:"status"`         // StatusMalicious / StatusSuspicious
	Note   string `json:"note,omitempty"` // insan-okur bağlam ("Feodo C2: QakBot" gibi)
	Source string `json:"-"`              // SourceStatic / SourceFeed
}

// DB, zararlı IP'lerin thread-safe bir tablosudur.
type DB struct {
	mu  sync.RWMutex
	set map[string]Entry
}

// New, gömülü listeyi (ve varsa disk override'ını) yükleyerek bir DB döndürür.
func New() *DB {
	db := &DB{set: make(map[string]Entry)}
	db.loadFromString(embeddedList)

	if path := os.Getenv(EnvOverride); path != "" {
		_ = db.LoadFile(path) // override opsiyonel; hata yutulur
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

func (d *DB) loadFromString(s string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, line := range strings.Split(s, "\n") {
		d.addLocked(line)
	}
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
// diğer kaynaklar (gömülü liste) dokunulmadan kalır. Geçersiz IP'ler atlanır;
// eklenen kayıt sayısı döner.
func (d *DB) ReplaceSource(source string, entries map[string]Entry) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	for ip, e := range d.set {
		if e.Source == source {
			delete(d.set, ip)
		}
	}
	n := 0
	for ip, e := range entries {
		if net.ParseIP(ip) == nil {
			continue
		}
		e.Source = source
		if e.Status == "" {
			e.Status = StatusMalicious
		}
		d.set[ip] = e
		n++
	}
	return n
}

// Lookup, bir IP'nin tehdit durumunu döndürür (bilinmiyorsa StatusClean).
func (d *DB) Lookup(ip string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if e, ok := d.set[ip]; ok {
		return e.Status
	}
	return StatusClean
}

// Note, zararlı bir IP'nin bağlam notunu döndürür (yoksa boş).
func (d *DB) Note(ip string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.set[ip].Note
}

// Count, yüklü zararlı IP sayısını döndürür.
func (d *DB) Count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.set)
}
