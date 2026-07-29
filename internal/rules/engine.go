// internal/rules/engine.go
//
// Rules engine: statik anomali tespiti ve dinamik davranış profilleme.
//
//	Katman 1 — Statik (YAML): process profilleri (forbidden syscall) ve
//	           LOLBin syscall kombinasyonları. Her zaman çalışır.
//	Katman 2 — Dinamik (Baseline): sistem belirli bir süre çalıştıktan
//	           sonra her process için "normal" syscall kümesini öğrenir.
//	           Alarm üretmez; poisoned baseline'a karşı korumalıdır.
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

// Engine, kuralları ve dinamik baseline durumunu tutar.
type Engine struct {
	cfg       *Config
	startTime time.Time
	publish   func(*event.Event) // yeni alarmları timeline'a basar (nil olabilir)

	mu            sync.RWMutex
	candidate     map[string]map[string]struct{} // öğrenme sırasında biriken syscall kümeleri (process adı -> set)
	baseline      map[string]map[string]struct{} // finalize edilmiş normal profil
	baselineReady bool
	latest        []Alert             // en son değerlendirmenin sonucu (HTTP handler bunu okur)
	prevKeys      map[string]struct{} // önceki turda görülen alarm anahtarları (tekrarları basmamak için)

	approved    map[string]map[string]struct{} // kullanıcı onayıyla profile eklenen syscall'lar (UI'da ayrı gösterilir)
	persistPath string                         // baseline.json yolu ("" = disk kalıcılığı kapalı)
	finalizedAt time.Time                      // baseline'ın donduğu an (sıfır değer = henüz öğreniyor)
	disabled    bool                           // davranış profili motoru kapalı (öğrenme + sapma tespiti durur)
}

// New, verilen config ile bir Engine oluşturur. cfg nil ise yalnızca
// dinamik baseline mantığı çalışır (statik kural yoktur).
func New(cfg *Config) *Engine {
	if cfg == nil {
		cfg = &Config{}
	}
	// Eksik/0 değer geriye uyumlu biçimde tek yeni syscall'da alarm verir.
	if cfg.Learning.MinDeviationSyscalls <= 0 {
		cfg.Learning.MinDeviationSyscalls = 1
	}
	return &Engine{
		cfg:       cfg,
		startTime: time.Now(),
		candidate: make(map[string]map[string]struct{}),
		baseline:  make(map[string]map[string]struct{}),
		prevKeys:  make(map[string]struct{}),
		approved:  make(map[string]map[string]struct{}),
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

// uptime, motor başladığından bu yana geçen süreyi döndürür.
func (e *Engine) uptime() time.Duration { return time.Since(e.startTime) }

// Evaluate, verilen süreç görüntüsünü değerlendirir, alarmları üretir,
// dinamik baseline durumunu günceller ve sonucu saklar.
func (e *Engine) Evaluate(procs []ProcessProfile) []Alert {
	var alerts []Alert

	// --- Katman 1: Statik kurallar (her zaman) ---
	lolbinActive := false
	for _, p := range procs {
		alerts = append(alerts, e.checkProfile(p)...)
		la := e.checkLolbins(p)
		if len(la) > 0 {
			lolbinActive = true
		}
		alerts = append(alerts, la...)
	}

	// --- Katman 2: Dinamik baseline ---
	alerts = append(alerts, e.updateBaseline(procs, lolbinActive)...)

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

// updateBaseline, dinamik baseline öğrenmesini ve finalize akışını yönetir.
//
// Poisoned baseline koruması:
//  1. Statik kurallar öğrenme sırasında da çalışır (Evaluate'te yapılır).
//  2. Öğrenilen profil finalize edilmeden önce statik forbidden listesinden
//     geçirilir; yasaklı syscall içeren adaylar baseline'a alınmaz.
//  3. Sistem açılışından itibaren min_uptime beklenir.
//  4. reject_if_lolbin_active açıksa ve o an aktif bir LOLBin alarmı varsa
//     finalize ertelenir (baseline zehirlenmiş olabilir).
func (e *Engine) updateBaseline(procs []ProcessProfile, lolbinActive bool) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.disabled {
		return nil // motor kapalı: öğrenme de profil yönetimi de çalışmaz
	}
	if e.baselineReady {
		return nil
	}

	// Hâlâ öğreniyoruz: gözlemlenen syscall'ları biriktir. Başlangıç
	// execve'si süreç davranışı sayılmaz (syscallUsed); adaylar ilerideki
	// novelty ölçümüyle aynı davranış tanımını kullanır.
	for _, p := range procs {
		set := e.candidate[p.Name]
		if set == nil {
			set = make(map[string]struct{})
			e.candidate[p.Name] = set
		}
		for s := range p.Syscalls {
			if syscallUsed(p.Syscalls, s) {
				set[s] = struct{}{}
			}
		}
	}

	// Henüz finalize zamanı gelmedi mi?
	minUptime := time.Duration(e.cfg.Learning.MinUptimeMinutes) * time.Minute
	if e.uptime() < minUptime {
		return nil
	}
	// LOLBin aktifken baseline finalize etme (4).
	if e.cfg.Learning.RejectIfLolbinActive && lolbinActive {
		return nil
	}

	// Finalize: adayları statik forbidden listesinden geçir (2).
	for name, set := range e.candidate {
		if e.candidateIsPoisoned(name, set) {
			continue // zehirli profili baseline'a alma
		}
		e.baseline[name] = set
	}
	// Öğrenme sırasında kullanıcı onayı verildiyse profillere işle.
	for name, ap := range e.approved {
		if set, ok := e.baseline[name]; ok {
			for s := range ap {
				set[s] = struct{}{}
			}
		}
	}
	e.baselineReady = true
	e.finalizedAt = time.Now()
	e.saveLocked() // restart öğrenmeyi sıfırlamasın
	return nil
}

// candidateIsPoisoned, aday bir profilin statik kurallara göre zararlı
// syscall içerip içermediğini söyler. Çağıran e.mu kilidini tutmalıdır.
func (e *Engine) candidateIsPoisoned(name string, set map[string]struct{}) bool {
	if prof, ok := e.cfg.Profiles[name]; ok {
		for _, f := range prof.Forbidden {
			if _, bad := set[f]; bad {
				return true
			}
		}
	}
	for _, lb := range e.cfg.Lolbins {
		if lb.Name != name {
			continue
		}
		for _, combo := range lb.Combinations {
			if hasAllSet(set, combo.Syscalls) {
				return true
			}
		}
	}
	return false
}

// Adım 4'te novelty-kaynağı olarak yeniden bağlanacak; şu an alarm üretmez.
// detectDeviationsLocked, baseline finalize edildikten sonra her sürecin
// baseline dışı syscall'larını raporlar. Çağıran e.mu kilidini tutmalıdır.
func (e *Engine) detectDeviationsLocked(procs []ProcessProfile) []Alert {
	var alerts []Alert
	for _, p := range procs {
		if e.baselineIgnored(p.Name) {
			continue
		}
		base, ok := e.baseline[p.Name]
		if !ok {
			continue // bu process için öğrenilmiş normal profil yok
		}
		var dev []string
		for s := range p.Syscalls {
			if !syscallUsed(p.Syscalls, s) {
				continue // başlangıç execve'si sapma değildir
			}
			if _, normal := base[s]; !normal {
				dev = append(dev, s)
			}
		}
		if len(dev) < e.cfg.Learning.MinDeviationSyscalls {
			continue
		}
		sort.Strings(dev)
		alerts = append(alerts, Alert{
			PID:      p.PID,
			Process:  p.Name,
			User:     p.User,
			Reason:   fmt.Sprintf("Davranış profili dışı syscall: %s", strings.Join(dev, ", ")),
			Severity: "medium",
			Source:   SourceBaseline,
			Syscalls: dev,
		})
	}
	return alerts
}

// Adım 4'te novelty-kaynağı olarak yeniden bağlanacak; şu an alarm üretmez.
// baselineIgnored, yalnız dinamik baseline sapma katmanından muaf süreçleri
// söyler. Statik profil, LOLBin, Sigma ve korelasyon motorları etkilenmez.
func (e *Engine) baselineIgnored(name string) bool {
	for _, ignored := range e.cfg.Learning.IgnoreProcesses {
		if name == ignored {
			return true
		}
	}
	return false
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

func hasAllSet(have map[string]struct{}, need []string) bool {
	for _, n := range need {
		if _, ok := have[n]; !ok {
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
