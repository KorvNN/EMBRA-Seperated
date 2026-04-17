// internal/threat/threat.go
//
// IP itibar (reputation) kontrolü. Bilinen zararlı IP adreslerinin bir
// kümesini tutar ve hızlı lookup sağlar. Liste binary'ye gömülüdür
// (go:embed) ve isteğe bağlı olarak disk'ten genişletilebilir.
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

// EnvOverride: bu ortam değişkeni bir dosya yolu içeriyorsa, o dosyadaki
// IP'ler gömülü listenin üzerine eklenir.
const EnvOverride = "SYSWARD_THREATLIST"

//go:embed data/blocklist.txt
var embeddedList string

// DB, zararlı IP'lerin thread-safe bir kümesidir.
type DB struct {
	mu  sync.RWMutex
	set map[string]struct{}
}

// New, gömülü listeyi (ve varsa disk override'ını) yükleyerek bir DB döndürür.
func New() *DB {
	db := &DB{set: make(map[string]struct{})}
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

// addLocked, tek bir satırı temizleyip geçerliyse kümeye ekler.
// Çağıran d.mu kilidini tutmalıdır.
func (d *DB) addLocked(line string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	if net.ParseIP(line) == nil {
		return
	}
	d.set[line] = struct{}{}
}

// Lookup, bir IP'nin tehdit durumunu döndürür: StatusMalicious veya StatusClean.
func (d *DB) Lookup(ip string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if _, ok := d.set[ip]; ok {
		return StatusMalicious
	}
	return StatusClean
}

// Count, yüklü zararlı IP sayısını döndürür.
func (d *DB) Count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.set)
}
