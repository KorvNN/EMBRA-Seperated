// internal/bus/bus.go
//
// Basit in-process pub/sub. Collector'lar Publish ile event basar;
// aboneler (store, tespit, korelasyon) kendi kanallarından okur.
//
// Publish asla bloklamaz: abonenin buffer'ı doluysa event o abone için
// düşürülür ve sayaç artar. Yavaş bir tüketici hiçbir collector'ı
// durduramaz — kayıp, kilitlenmeye tercih edilir ve Dropped ile görünürdür.
package bus

import (
	"sync"
	"sync/atomic"

	"embra/internal/event"
)

// Bus, abone kanallarını yöneten yayın merkezidir.
type Bus struct {
	mu      sync.RWMutex
	subs    []chan *event.Event
	dropped atomic.Uint64
}

// New, boş bir Bus döndürür.
func New() *Bus { return &Bus{} }

// Subscribe, verilen buffer boyutunda yeni bir abone kanalı döndürür.
func (b *Bus) Subscribe(buffer int) <-chan *event.Event {
	ch := make(chan *event.Event, buffer)
	b.mu.Lock()
	b.subs = append(b.subs, ch)
	b.mu.Unlock()
	return ch
}

// Publish, event'i tüm abonelere bloklamadan ve içerik bazlı tekilleştirme
// yapmadan dağıtır. Güvenlik motorları her ham olayı görmelidir; tekrarların
// görsel olarak gruplanması tüketici/sunum katmanının sorumluluğudur.
func (b *Bus) Publish(ev *event.Event) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
			b.dropped.Add(1)
		}
	}
}

// Dropped, buffer dolu olduğu için düşürülen toplam event sayısını döndürür.
func (b *Bus) Dropped() uint64 { return b.dropped.Load() }
