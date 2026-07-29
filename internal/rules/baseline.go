// internal/rules/baseline.go
//
// Dinamik baseline'ın görünürlük + yönetim katmanı:
//
//   - BaselineSnapshot: dashboard'ın okuduğu anlık görüntü (öğrenme
//     durumu, kalan süre, öğrenilen process→syscall profilleri).
//   - Approve: kullanıcının "bu benim normalim" dediği syscall'ları
//     profile işler — aynı sapma bir daha alarm üretmez.
//   - Disk kalıcılığı (baseline.json): finalize edilen profil ve onaylar
//     diske yazılır; restart 30 dakikalık öğrenmeyi sıfırlamaz.
package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// BaselineProcess, tek bir sürecin öğrenilmiş normal profili.
type BaselineProcess struct {
	Name     string   `json:"name"`
	Syscalls []string `json:"syscalls"`
	Approved []string `json:"approved,omitempty"` // kullanıcı onayıyla eklenenler
}

// BaselineStatus, /api/baseline yanıtı: öğrenme durumu + profiller.
type BaselineStatus struct {
	Enabled            bool              `json:"enabled"`
	AlarmsEnabled      bool              `json:"alarms_enabled"`
	Ready              bool              `json:"ready"`
	LearningElapsedSec int               `json:"learning_elapsed_sec"`
	LearningTotalSec   int               `json:"learning_total_sec"`
	FinalizedAt        *time.Time        `json:"finalized_at,omitempty"`
	Persisted          bool              `json:"persisted"` // baseline.json'a yazılıyor mu
	Processes          []BaselineProcess `json:"processes"`
}

// BaselineSnapshot, baseline'ın anlık görüntüsünü döndürür (thread-safe).
// Öğrenme sürerken biriken adaylar gösterilir ki kullanıcı motorun
// çalıştığını finalize'ı beklemeden görebilsin.
func (e *Engine) BaselineSnapshot() BaselineStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()

	src := e.baseline
	if !e.baselineReady {
		src = e.candidate
	}
	// İsim kümesi: öğrenilmiş profiller ∪ yalnız-onaylı süreçler. Relearn
	// sonrası profil silinse de onaylar durur; yalnız-onaylı süreç de listede
	// görünmeli ki onayı kaldırılabilsin.
	names := make(map[string]struct{}, len(src)+len(e.approved))
	for name := range src {
		names[name] = struct{}{}
	}
	for name := range e.approved {
		names[name] = struct{}{}
	}
	procs := make([]BaselineProcess, 0, len(names))
	for name := range names {
		ap := e.approved[name]
		// Görüntülenen liste = öğrenilmiş ∪ onaylı; onaylı bir syscall
		// öğrenilmemiş olsa bile görünsün (kaldırılabilir olsun).
		union := make(map[string]struct{}, len(src[name])+len(ap))
		for s := range src[name] {
			union[s] = struct{}{}
		}
		for s := range ap {
			union[s] = struct{}{}
		}
		procs = append(procs, BaselineProcess{
			Name:     name,
			Syscalls: sortedKeys(union),
			Approved: sortedKeys(ap),
		})
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].Name < procs[j].Name })

	total := e.cfg.Learning.MinUptimeMinutes * 60
	elapsed := int(e.uptime().Seconds())
	if e.baselineReady || elapsed > total {
		elapsed = total
	}
	st := BaselineStatus{
		Enabled:            !e.disabled,
		AlarmsEnabled:      false,
		Ready:              e.baselineReady,
		LearningElapsedSec: elapsed,
		LearningTotalSec:   total,
		Persisted:          e.persistPath != "",
		Processes:          procs,
	}
	if !e.finalizedAt.IsZero() {
		fa := e.finalizedAt
		st.FinalizedAt = &fa
	}
	return st
}

// Approve, verilen syscall'ları sürecin normal profiline işler. Profil
// varsa (baseline ya da öğrenme adayı) doğrudan genişletilir — bir sonraki
// değerlendirme turunda sapma alarmı kesilir. Onaylar ayrıca approved
// kümesinde tutulur (UI'da "onaylı" olarak işaretlenir) ve diske yazılır.
func (e *Engine) Approve(process string, syscalls []string) error {
	process = strings.TrimSpace(process)
	if process == "" {
		return errors.New("process adı boş olamaz")
	}
	clean := make([]string, 0, len(syscalls))
	for _, s := range syscalls {
		if s = strings.TrimSpace(s); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return errors.New("en az bir syscall gerekli")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	ap := e.approved[process]
	if ap == nil {
		ap = make(map[string]struct{})
		e.approved[process] = ap
	}
	for _, s := range clean {
		ap[s] = struct{}{}
		// Var olan profillere hemen işle; profili olmayan bir süreç için
		// yeni baseline girdisi AÇILMAZ — tek syscall'lık bir profil, o
		// sürecin diğer tüm syscall'larını sapma olarak patlatırdı.
		if set, ok := e.baseline[process]; ok {
			set[s] = struct{}{}
		}
		if set, ok := e.candidate[process]; ok {
			set[s] = struct{}{}
		}
	}
	return e.saveLocked()
}

// Unapprove, daha önce onaylanmış syscall'ları geri çeker: approved
// kümesinden ve (varsa) baseline/aday profilden çıkarır — böylece o syscall
// bir sonraki turda yeniden sapma olarak raporlanır. Yanlış verilen bir onayı
// geri almak içindir.
func (e *Engine) Unapprove(process string, syscalls []string) error {
	process = strings.TrimSpace(process)
	if process == "" {
		return errors.New("process adı boş olamaz")
	}
	clean := make([]string, 0, len(syscalls))
	for _, s := range syscalls {
		if s = strings.TrimSpace(s); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return errors.New("en az bir syscall gerekli")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	ap := e.approved[process]
	if ap == nil {
		return fmt.Errorf("%q için onaylı syscall yok", process)
	}
	for _, s := range clean {
		delete(ap, s)
		// Onayın profillere işlenmiş etkisini de geri al ki syscall yeniden
		// sapma sayılsın.
		if set, ok := e.baseline[process]; ok {
			delete(set, s)
		}
		if set, ok := e.candidate[process]; ok {
			delete(set, s)
		}
	}
	if len(ap) == 0 {
		delete(e.approved, process)
	}
	return e.saveLocked()
}

// ResetBaseline, öğrenilmiş tüm profilleri siler ve öğrenmeyi sıfırdan
// başlatır (min_uptime penceresi yeniden işler). Kullanıcı onayları
// (approved) korunur — finalize sırasında yeni profillere tekrar işlenir.
// Yeni durum diske yazılır.
func (e *Engine) ResetBaseline() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.candidate = make(map[string]map[string]struct{})
	e.baseline = make(map[string]map[string]struct{})
	e.prevKeys = make(map[string]struct{})
	e.baselineReady = false
	e.finalizedAt = time.Time{}
	e.startTime = time.Now()
	return e.saveLocked()
}

// SetBaselineEnabled, davranış profili motorunu açar/kapar. Kapalıyken
// ne öğrenme ne sapma tespiti çalışır; durum diske yazılır (restart'ta
// korunur). Statik kurallar (profile/lolbin) ve Sigma etkilenmez.
func (e *Engine) SetBaselineEnabled(on bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.disabled = !on
	return e.saveLocked()
}

// Import, dışa aktarılmış bir baseline.json içeriğini yükler.
//
//	mode "replace": mevcut profiller tamamen dosyadakilerle değiştirilir.
//	mode "add":     yalnız mevcut olmayan süreç profilleri eklenir; var
//	                olanların üstüne yazılmaz.
//
// Dosyada hazır profil varsa motor "ready" kabul edilir (öğrenme atlanır).
// Kaç süreç profilinin işlendiği döner.
func (e *Engine) Import(data []byte, mode string) (int, error) {
	var f baselineFile
	if err := json.Unmarshal(data, &f); err != nil {
		return 0, fmt.Errorf("baseline dosyası çözümlenemedi: %w", err)
	}
	if len(f.Baseline) == 0 {
		return 0, errors.New("dosyada süreç profili yok (baseline alanı boş)")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	switch mode {
	case "replace":
		e.baseline = toSets(f.Baseline)
		e.approved = toSets(f.Approved)
		e.finalizedAt = f.FinalizedAt
		n = len(f.Baseline)
	case "add":
		for name, list := range f.Baseline {
			if _, exists := e.baseline[name]; exists {
				continue // var olanın üstüne yazma
			}
			e.baseline[name] = toSet(list)
			if ap, ok := f.Approved[name]; ok {
				e.approved[name] = toSet(ap)
			}
			n++
		}
	default:
		return 0, fmt.Errorf("geçersiz mod %q (replace ya da add olmalı)", mode)
	}
	e.baselineReady = true
	if e.finalizedAt.IsZero() {
		e.finalizedAt = time.Now()
	}
	return n, e.saveLocked()
}

// ExportJSON, mevcut profil durumunu baseline.json biçiminde döndürür —
// yedekleme ve başka makineye taşıma için.
func (e *Engine) ExportJSON() ([]byte, error) {
	e.mu.RLock()
	f := e.fileLocked()
	e.mu.RUnlock()
	return json.MarshalIndent(f, "", "  ")
}

/* ---------- Disk kalıcılığı ---------- */

// baselineFile, baseline.json şeması.
type baselineFile struct {
	SavedAt     time.Time           `json:"saved_at"`
	Ready       bool                `json:"ready"`
	Disabled    bool                `json:"disabled,omitempty"`
	FinalizedAt time.Time           `json:"finalized_at,omitempty"`
	Baseline    map[string][]string `json:"baseline"`
	Approved    map[string][]string `json:"approved"`
}

// fileLocked, motor durumunu dosya şemasına çevirir. Çağıran e.mu tutmalı.
func (e *Engine) fileLocked() baselineFile {
	return baselineFile{
		SavedAt:     time.Now(),
		Ready:       e.baselineReady,
		Disabled:    e.disabled,
		FinalizedAt: e.finalizedAt,
		Baseline:    toLists(e.baseline),
		Approved:    toLists(e.approved),
	}
}

// LoadBaseline, kalıcılık yolunu ayarlar ve varsa kayıtlı baseline'ı
// yükler. Kayıt "ready" ise öğrenme atlanır (restart sonrası 30 dakika
// yeniden beklenmez). Dosya yoksa hata değildir (ilk çalıştırma).
func (e *Engine) LoadBaseline(path string) (ready bool, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.persistPath = path

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var f baselineFile
	if err := json.Unmarshal(data, &f); err != nil {
		return false, fmt.Errorf("baseline dosyası çözümlenemedi: %w", err)
	}
	e.baseline = toSets(f.Baseline)
	e.approved = toSets(f.Approved)
	e.baselineReady = f.Ready
	e.finalizedAt = f.FinalizedAt
	e.disabled = f.Disabled
	return f.Ready, nil
}

// saveLocked, mevcut baseline + onayları diske yazar (atomik: tmp+rename).
// Çağıran e.mu kilidini tutmalıdır. persistPath boşsa sessizce atlanır.
func (e *Engine) saveLocked() error {
	if e.persistPath == "" {
		return nil
	}
	data, err := json.MarshalIndent(e.fileLocked(), "", "  ")
	if err != nil {
		return err
	}
	tmp := e.persistPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, e.persistPath)
}

/* ---------- set <-> liste dönüşümleri ---------- */

func sortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func toLists(m map[string]map[string]struct{}) map[string][]string {
	out := make(map[string][]string, len(m))
	for name, set := range m {
		out[name] = sortedKeys(set)
	}
	return out
}

func toSet(list []string) map[string]struct{} {
	set := make(map[string]struct{}, len(list))
	for _, s := range list {
		set[s] = struct{}{}
	}
	return set
}

func toSets(m map[string][]string) map[string]map[string]struct{} {
	out := make(map[string]map[string]struct{}, len(m))
	for name, list := range m {
		out[name] = toSet(list)
	}
	return out
}
