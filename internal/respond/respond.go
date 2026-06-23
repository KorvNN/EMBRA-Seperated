// internal/respond, opt-in oto-tepki katmanı: yüksek-güven tespit
// sinyallerinde süreci SIGSTOP ile DONDURUR (öldürmez — geri dönülebilir).
//
// Felsefe: EMBRA "izler ve önerir, sistemi değiştirmez." Oto-tepki bunun
// bilinçli, opt-in istisnasıdır — varsayılan KAPALIDIR, yalnız kullanıcı
// açıkça açarsa (EMBRA_AUTO_SUSPEND) devreye girer. Öldürme değil dondurma
// seçilir ki yanlış pozitifte süreç panelden resume ile geri döndürülebilsin.
//
// Tetikleyiciler yalnız DÜŞÜK-FP, yüksek-güven sinyallerdir:
//   - correlation zincirleri (çok-adımlı = yüksek güven)
//   - mass_delete (çekirdek hız sayacı — ransomware/wiper)
//
// Tek-event güvenlik olayları (ptrace, tek setuid...) FP'ye daha açık
// olduğundan oto-tepki TETİKLEMEZ; onlar yalnız alarmlanır.
package respond

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"embra/internal/event"
)

// dedupWindow, aynı PID için tekrar tekrar SIGSTOP denememek içindir.
const dedupWindow = 30 * time.Second

// Responder, bus'tan gelen event'leri izler ve tetikleyici bir alarmda
// hedef süreci dondurur. suspend, PID doğrulaması + SIGSTOP'u yapan
// enjekte edilmiş fonksiyondur (HTTP katmanından bağımsız).
type Responder struct {
	suspend func(pid int) error
	publish func(*event.Event)
	enabled atomic.Bool // çalışma anında aç/kapa (varsayılan kapalı)

	mu    sync.Mutex
	acted map[uint32]time.Time // pid → son tepki (dedup)
}

// SetEnabled, oto-tepkiyi çalışma anında açar/kapatır (UI toggle + env).
func (r *Responder) SetEnabled(on bool) { r.enabled.Store(on) }

// Enabled, oto-tepkinin açık olup olmadığını döndürür.
func (r *Responder) Enabled() bool { return r.enabled.Load() }

// New, verilen suspend fonksiyonu ve alarm yayıncısıyla bir Responder döndürür.
func New(suspend func(pid int) error, publish func(*event.Event)) *Responder {
	return &Responder{
		suspend: suspend,
		publish: publish,
		acted:   map[uint32]time.Time{},
	}
}

// Run, abone kanalını kapanana dek okur (main.go'da goroutine).
func (r *Responder) Run(events <-chan *event.Event) {
	for ev := range events {
		r.handle(ev)
	}
}

// handle, tetikleyici bir event'te süreci dondurur ve sonucu alarmlar.
func (r *Responder) handle(ev *event.Event) {
	if !r.enabled.Load() {
		return
	}
	reason, ok := trigger(ev)
	if !ok || ev.PID == 0 {
		return
	}

	now := time.Now()
	r.mu.Lock()
	if last, seen := r.acted[ev.PID]; seen && now.Sub(last) < dedupWindow {
		r.mu.Unlock()
		return
	}
	r.acted[ev.PID] = now
	// Harita şişmesini önle.
	if len(r.acted) > 1024 {
		for pid, t := range r.acted {
			if now.Sub(t) >= dedupWindow {
				delete(r.acted, pid)
			}
		}
	}
	r.mu.Unlock()

	err := r.suspend(int(ev.PID))
	r.publish(r.result(ev, reason, err))
}

// trigger, event'in oto-tepki eşiğini karşılayıp karşılamadığını ve insan-okur
// gerekçeyi döndürür. Yalnız yüksek-güven, düşük-FP sinyaller.
func trigger(ev *event.Event) (string, bool) {
	switch ev.Type {
	case event.TypeMassDelete:
		return "toplu dosya imhası (ransomware/wiper)", true
	case event.TypeAlert:
		if ev.Fields["rule_source"] == "correlation" {
			name := ev.Fields["correlation"]
			if name == "" {
				name = "korelasyon zinciri"
			}
			return name, true
		}
	}
	return "", false
}

// result, tepkinin sonucunu timeline'a basılacak alarma çevirir.
func (r *Responder) result(src *event.Event, reason string, err error) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeAlert)
	ev.PID = src.PID
	ev.PPID = src.PPID
	ev.Comm = src.Comm
	ev.Binary = src.Binary
	ev.User = src.User
	ev.Severity = "critical"
	ev.Fields = map[string]string{
		"rule_source": "auto_response",
		"action":      "auto_suspend",
		"reason":      reason,
	}
	if tech := src.Fields["technique"]; tech != "" {
		ev.Fields["technique"] = tech
	}
	if err != nil {
		ev.Fields["result"] = "başarısız"
		ev.Message = fmt.Sprintf("Oto-tepki: PID %d dondurulamadı (%s) — %s",
			src.PID, reason, err.Error())
		return ev
	}
	ev.Fields["result"] = "donduruldu"
	ev.Message = fmt.Sprintf("Oto-tepki: PID %d donduruldu (SIGSTOP) — %s. "+
		"İnceleyip panelden sürdürebilir veya sonlandırabilirsiniz.",
		src.PID, reason)
	return ev
}
