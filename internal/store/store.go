// internal/store/store.go
//
// Event timeline'ının kalıcı deposu. Store bir interface'tir: standalone
// modda gömülü SQLite kullanılır; merkezi kurulumda aynı interface'in
// arkasına uzak bir backend (ClickHouse/Postgres) konabilir. Üst katmanlar
// (API, korelasyon) yalnızca bu interface'i tanır.
package store

import (
	"time"

	"embra/internal/event"
)

// Filter, Query için süzme ölçütleri. Sıfır değerli alanlar "süzme" demektir.
type Filter struct {
	Since    time.Time // bu andan sonrakiler (dahil)
	Until    time.Time // bu andan öncekiler (dahil)
	PID      uint32
	Source   string
	Type     string
	Severity string
	Limit    int // 0 → varsayılan (200), üst sınır 5000
}

// Store, event timeline'ının kalıcı deposu.
type Store interface {
	// Append, tek bir event'i depoya yazar.
	Append(ev *event.Event) error
	// Query, filtreye uyan event'leri yeniden-eskiye sıralı döndürür.
	Query(f Filter) ([]event.Event, error)
	// Prune, verilen süreden eski kayıtları siler ve toplam satır sayısını
	// maxRows'un altına indirir (maxRows 0 ise satır sınırı uygulanmaz).
	Prune(olderThan time.Duration, maxRows int64) error
	// ClearAlerts, anomali kayıtlarını (type=alert + high/critical event'ler)
	// siler ve silinen satır sayısını döndürür. Diğer event'ler (info/low/
	// medium telemetri) kalır.
	ClearAlerts() (int64, error)
	// Close, depoyu kapatır.
	Close() error
}
