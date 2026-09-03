// internal/rules/engine.go
//
// Rules engine: statik process profilleri ve LOLBin kombinasyonları.
//
//	Katman 1 — Statik (YAML): process profilleri (forbidden syscall) ve
//	           LOLBin syscall kombinasyonları. Her zaman çalışır.
package rules

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"embra/internal/event"
)

// Engine, statik profil/LOLBin kurallarını ve son alarm durumunu tutar.
type Engine struct {
	cfg     *Config
	publish func(*event.Event) // yeni alarmları timeline'a basar (nil olabilir)

	mu       sync.RWMutex
	latest   []Alert             // en son değerlendirmenin sonucu (HTTP handler bunu okur)
	prevKeys map[string]struct{} // önceki turda görülen alarm anahtarları (tekrarları basmamak için)
}

// New, verilen config ile bir Engine oluşturur. cfg nil ise boş bir statik
// kural kümesi kullanılır.
func New(cfg *Config) *Engine {
	if cfg == nil {
		cfg = &Config{}
	}
	return &Engine{
		cfg:      cfg,
		prevKeys: make(map[string]struct{}),
	}
}

// SetPublisher, yeni üretilen alarmların event olarak basılacağı fonksiyonu
// ayarlar. Start çağrılmadan önce ayarlanmalıdır.
func (e *Engine) SetPublisher(pub func(*event.Event)) { e.publish = pub }

// Start, motoru periyodik olarak çalıştıran bir goroutine başlatır.
// source her tetiklemede güncel süreç görüntüsünü döndürmelidir.
// stop kapatıldığında döngü sonlanır (nil verilirse süresiz çalışır).
func (e *Engine) Start(interval time.Duration, source func() []ProcessProfile, stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		e.Evaluate(source()) // ilk değerlendirmeyi hemen yap
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				e.Evaluate(source())
			}
		}
	}()
}

// Alerts, son değerlendirmede üretilen alarmları döndürür (thread-safe).
func (e *Engine) Alerts() []Alert {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Alert, len(e.latest))
	copy(out, e.latest)
	return out
}

// Evaluate, verilen süreç görüntüsünü statik profil ve LOLBin kurallarıyla
// değerlendirir, alarmları üretir ve sonucu saklar.
func (e *Engine) Evaluate(procs []ProcessProfile) []Alert {
	var alerts []Alert

	for _, p := range procs {
		alerts = append(alerts, e.checkProfile(p)...)
		alerts = append(alerts, e.checkLolbins(p)...)
	}

	sortAlerts(alerts)

	// Yalnız bu turda İLK KEZ görülen alarmlar timeline'a basılır; alarm
	// sürdükçe her 10 saniyede bir kopya üretilmez.
	e.mu.Lock()
	newKeys := make(map[string]struct{}, len(alerts))
	var fresh []Alert
	for _, a := range alerts {
		k := a.Source + "|" + strconv.FormatUint(uint64(a.PID), 10) + "|" + a.Reason
		newKeys[k] = struct{}{}
		if _, seen := e.prevKeys[k]; !seen {
			fresh = append(fresh, a)
		}
	}
	e.prevKeys = newKeys
	e.latest = alerts
	e.mu.Unlock()

	if e.publish != nil {
		for _, a := range fresh {
			e.publish(alertEvent(a))
		}
	}
	return alerts
}

// alertEvent, bir Alert'i ortak event modeline çevirir.
func alertEvent(a Alert) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeAlert)
	ev.PID = a.PID
	ev.Comm = a.Process
	ev.User = a.User
	ev.Severity = a.Severity
	ev.Message = a.Reason
	ev.Fields = map[string]string{
		"rule_source": a.Source,
		"syscalls":    strings.Join(a.Syscalls, ","),
	}
	return ev
}

// checkProfile, profillenmiş bir süreç yasaklı bir syscall kullandıysa alarm üretir.
func (e *Engine) checkProfile(p ProcessProfile) []Alert {
	prof, ok := e.cfg.Profiles[p.Name]
	if !ok {
		return nil
	}
	var hit []string
	for _, f := range prof.Forbidden {
		if syscallUsed(p.Syscalls, f) {
			hit = append(hit, f)
		}
	}
	if len(hit) == 0 {
		return nil
	}
	return []Alert{{
		PID:      p.PID,
		Process:  p.Name,
		User:     p.User,
		Reason:   fmt.Sprintf("Yasaklı syscall kullanımı: %s", strings.Join(hit, ", ")),
		Severity: prof.Severity,
		Source:   SourceProfile,
		Syscalls: hit,
	}}
}

// checkLolbins, sürecin adı bir LOLBin ile eşleşiyor ve tanımlı bir
// kombinasyonun tüm syscall'ları görülmüşse alarm üretir.
func (e *Engine) checkLolbins(p ProcessProfile) []Alert {
	var alerts []Alert
	for _, lb := range e.cfg.Lolbins {
		if lb.Name != p.Name {
			continue
		}
		for _, combo := range lb.Combinations {
			if hasAll(p.Syscalls, combo.Syscalls) {
				alerts = append(alerts, Alert{
					PID:      p.PID,
					Process:  p.Name,
					User:     p.User,
					Reason:   combo.Description,
					Severity: combo.Severity,
					Source:   SourceLolbin,
					Syscalls: append([]string(nil), combo.Syscalls...),
				})
			}
		}
	}
	return alerts
}

// syscallUsed, sürecin bir syscall'ı "gerçekten" kullanıp kullanmadığını
// söyler. execve özel durumdur: sayaçlar PID bazlı olduğundan her sürecin
// setinde kendi başlangıç execve'si vardır — tek execve süreç değil,
// onu başlatan fork+exec'tir. Bu yüzden execve ancak ikinci kullanımda
// (sürecin kendisi bir şey exec ettiğinde) sayılır; diğerlerinde tek
// kullanım yeter.
func syscallUsed(have map[string]uint64, name string) bool {
	c := have[name]
	if name == "execve" || name == "execveat" {
		return c >= 2
	}
	return c >= 1
}

// hasAll, syscalls kümesinin (count map) need içindeki tüm öğeleri içerip içermediğini söyler.
func hasAll(have map[string]uint64, need []string) bool {
	for _, n := range need {
		if !syscallUsed(have, n) {
			return false
		}
	}
	return true
}

// sortAlerts, alarmları önem sırasına (critical > high > medium > low) ve
// ardından PID'ye göre sıralar.
func sortAlerts(a []Alert) {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	sort.Slice(a, func(i, j int) bool {
		ri, rj := rank[a[i].Severity], rank[a[j].Severity]
		if ri != rj {
			return ri < rj
		}
		return a[i].PID < a[j].PID
	})
}
