// internal/noise — tekrarlayan telemetri bastırıcısı.
//
// Aynı olayın kısa aralıkla yüzlerce kez timeline'a düşmesi (hp-manager'ın
// her 2 saniyede nvidia-smi spawn etmesi, aynı hedefe tekrar tekrar
// connect, tarayıcının memfd seli…) feed'i okunmaz yapar ve veritabanını
// şişirir. Suppressor, collector'larla bus arasına girer: pencere içinde
// aynı anahtarla gelen olaylardan yalnız İLKİ geçer, gerisi sayılır.
// Pencere kapanıp olay yeniden geçtiğinde bastırılan tekrar sayısı
// Fields["suppressed"] ile taşınır — bilgi kaybolmaz, sıkışır.
//
// Alarmlar (TypeAlert) ASLA bastırılmaz — tespit katmanlarının kendi
// tekilleştirmesi vardır ve bir alarmı düşürmek kabul edilemez.
package noise

import (
	"strconv"
	"sync"
	"time"

	"embra/internal/event"
)

// Suppressor, publish zincirine giren tekrar filtresi. Thread-safe.
type Suppressor struct {
	window time.Duration
	next   func(*event.Event)

	mu   sync.Mutex
	seen map[string]*entry
	// exec'i bastırılan PID'ler: exit'leri de bastırılır ki timeline'da
	// karşılıksız "çıktı" satırları birikmesin.
	hiddenPID map[uint32]struct{}
	lastPrune time.Time
}

type entry struct {
	last  time.Time // pencereyi başlatan son GEÇEN olay
	count int       // o pencerede bastırılan tekrar sayısı
}

// New, verilen pencereyle bir Suppressor oluşturur. window <= 0 ise
// filtre devre dışıdır (her olay olduğu gibi geçer).
func New(window time.Duration, next func(*event.Event)) *Suppressor {
	return &Suppressor{
		window:    window,
		next:      next,
		seen:      make(map[string]*entry),
		hiddenPID: make(map[uint32]struct{}),
	}
}

// Publish, olayı filtreden geçirip zincirdeki sonraki yayıncıya iletir.
func (s *Suppressor) Publish(ev *event.Event) {
	if s.window <= 0 || ev.Type == event.TypeAlert {
		s.next(ev)
		return
	}

	key, exitPID := keyFor(ev)

	s.mu.Lock()
	now := time.Now()
	s.pruneLocked(now)

	// Exit özel durumu: exec'i bastırılmış bir sürecin çıkışı da gizlenir
	// (kayıt düşülür ki harita şişmesin); exec'i geçmiş süreçler için
	// exit anahtar bazlı değerlendirilir.
	if exitPID != 0 {
		if _, hidden := s.hiddenPID[exitPID]; hidden {
			delete(s.hiddenPID, exitPID)
			s.mu.Unlock()
			return
		}
	}

	e, ok := s.seen[key]
	if ok && now.Sub(e.last) < s.window {
		e.count++
		if ev.Type == event.TypeProcessExec && ev.PID != 0 {
			s.hiddenPID[ev.PID] = struct{}{}
		}
		s.mu.Unlock()
		return
	}
	// Pencere yeni (ya da süresi doldu): olay geçer; önceki pencerede
	// bastırılan varsa sayısını olaya işle.
	var suppressed int
	if ok {
		suppressed = e.count
	}
	s.seen[key] = &entry{last: now}
	s.mu.Unlock()

	if suppressed > 0 {
		if ev.Fields == nil {
			ev.Fields = map[string]string{}
		}
		ev.Fields["suppressed"] = strconv.Itoa(suppressed)
	}
	s.next(ev)
}

// keyFor, olayın tekrar anahtarını üretir. Exec/exit'te PID her spawn'da
// değiştiğinden anahtar ebeveyn + binary/comm üzerinden kurulur; diğer
// tiplerde aynı sürecin aynı mesajı tekrardır.
func keyFor(ev *event.Event) (key string, exitPID uint32) {
	switch ev.Type {
	case event.TypeProcessExec:
		return "x|" + strconv.FormatUint(uint64(ev.PPID), 10) + "|" + ev.Binary, 0
	case event.TypeProcessExit:
		return "q|" + strconv.FormatUint(uint64(ev.PPID), 10) + "|" + ev.Comm, ev.PID
	default:
		return ev.Type + "|" + strconv.FormatUint(uint64(ev.PID), 10) + "|" + ev.Message, 0
	}
}

// pruneLocked, süresi geçmiş kayıtları periyodik temizler (harita şişmesin).
// Çağıran s.mu kilidini tutmalıdır.
func (s *Suppressor) pruneLocked(now time.Time) {
	if now.Sub(s.lastPrune) < s.window || len(s.seen) < 1024 {
		return
	}
	for k, e := range s.seen {
		if now.Sub(e.last) >= s.window {
			delete(s.seen, k)
		}
	}
	s.lastPrune = now
}
