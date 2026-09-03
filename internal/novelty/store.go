// Package novelty, executable fingerprint'lerine bağlı davranış yeniliğini
// bellek içinde izler. Kalıcılık, HTTP API ve disk hata yönetimi Rock B2'dir.
package novelty

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"
)

// State, scoring motorunun tükettiği normatif novelty sonucudur.
type State string

const (
	StateNormal   State = "normal"
	StateNovel    State = "novel"
	StateLearning State = "learning"
	StateUnknown  State = "unknown"
	StateDisabled State = "disabled"
	StateError    State = "error"
)

const OutcomeSuccess = "success"

// Key, bir executable kimliğindeki düşük-kardinaliteli davranış sınıfıdır.
type Key struct {
	Fingerprint string `json:"fp"`
	Class       string `json:"class"`
	Qualifier   string `json:"qualifier"`
}

// Observation, tek bir puanlanabilir güvenlik event'inin öğrenme girdisidir.
// Generation PID+starttime gibi PID-reuse güvenli, oturumluk bir anahtardır.
type Observation struct {
	Key        Key
	Generation string
	Outcome    string
	Sticky     bool
}

type FPMeta struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

type Behavior struct {
	Key                  Key       `json:"key"`
	FirstSeen            time.Time `json:"first_seen"`
	LastSeen             time.Time `json:"last_seen"`
	Count                uint64    `json:"count"`
	Learned              bool      `json:"learned"`
	Approved             bool      `json:"approved"`
	Generations          int       `json:"generations"`
	LastGeneration       string    `json:"last_gen,omitempty"`
	LastQualifyingBucket int64     `json:"last_qualifying_bucket,omitempty"`
}

type Config struct {
	Disabled        bool
	LearnWindow     time.Duration
	BucketWidth     time.Duration
	CommitDelay     time.Duration
	Now             func() time.Time
	PersistPath     string
	MaxFingerprints int
	FlushQueueSize  int
}

type pendingCandidate struct {
	ID         string
	Key        Key
	Generation string
	Bucket     int64
	ObservedAt time.Time
	Due        time.Time
}

// Store, B1'in bellek-içi durum makinesidir. Tüm durum tek mutex altındadır;
// event başına goroutine/timer oluşturmaz.
type Store struct {
	mu sync.RWMutex

	enabled     bool
	storeError  error
	learnWindow time.Duration
	bucketWidth time.Duration
	commitDelay time.Duration
	now         func() time.Time
	maxFP       int

	fpMeta    map[string]*FPMeta
	fpLRU     *list.List
	fpNodes   map[string]*list.Element
	behaviors map[Key]*Behavior
	pending   map[string]pendingCandidate
	vetoed    map[string]struct{}
	evictions uint64

	persistPath       string
	flushQueue        chan struct{}
	stopWorker        chan struct{}
	workerDone        chan struct{}
	workerStarted     bool
	persistMu         sync.Mutex
	flushQueued       bool
	revision          uint64
	persistedRevision uint64
	flushErrors       uint64
	queueFull         uint64
	errorStatus       string
	closed            bool
	changed           chan struct{}
}

func New(cfg Config) *Store {
	if cfg.LearnWindow <= 0 {
		cfg.LearnWindow = 24 * time.Hour
	}
	if cfg.BucketWidth <= 0 {
		cfg.BucketWidth = time.Hour
	}
	if cfg.CommitDelay <= 0 {
		cfg.CommitDelay = 35 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MaxFingerprints <= 0 {
		cfg.MaxFingerprints = 4096
	}
	if cfg.FlushQueueSize <= 0 {
		cfg.FlushQueueSize = 1
	}
	s := &Store{
		enabled:     !cfg.Disabled,
		learnWindow: cfg.LearnWindow,
		bucketWidth: cfg.BucketWidth,
		commitDelay: cfg.CommitDelay,
		now:         cfg.Now,
		maxFP:       cfg.MaxFingerprints,
		fpMeta:      make(map[string]*FPMeta),
		fpLRU:       list.New(),
		fpNodes:     make(map[string]*list.Element),
		behaviors:   make(map[Key]*Behavior),
		pending:     make(map[string]pendingCandidate),
		vetoed:      make(map[string]struct{}),
		persistPath: strings.TrimSpace(cfg.PersistPath),
		flushQueue:  make(chan struct{}, cfg.FlushQueueSize),
		stopWorker:  make(chan struct{}),
		workerDone:  make(chan struct{}),
		changed:     make(chan struct{}),
	}
	s.initializePersistence()
	return s
}

// RecordFingerprint, process_exec anında fp yaşını davranış kayıtlarından
// bağımsız başlatır. Böylece ilk güvenlik olayı çok sonra gelse de T_learn
// executable'ın gerçek ilk görülme zamanından hesaplanır.
func (s *Store) RecordFingerprint(fp string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	fp = strings.TrimSpace(fp)
	if s.closed || !s.enabled || s.storeError != nil || !validFingerprint(fp) {
		return false
	}
	now := s.now()
	s.commitDueLocked(now)
	s.touchFingerprintLocked(fp, now)
	s.markDirtyLocked()
	return true
}

// Lookup, normatif öncelik sırasıyla novelty durumu döndürür. Geçerli bir fp
// ilk kez görülüyorsa fpMeta burada açılır; davranış öğrenme kaydı Observe'dadır.
func (s *Store) Lookup(key Key, sticky bool) State {
	s.mu.Lock()
	defer s.mu.Unlock()
	key = normalizeKey(key)
	if s.closed {
		return StateError
	}
	if !s.enabled {
		return StateDisabled
	}
	if s.storeError != nil {
		return StateError
	}
	now := s.now()
	s.commitDueLocked(now)
	if !validFingerprint(key.Fingerprint) {
		return StateUnknown
	}
	meta := s.touchFingerprintLocked(key.Fingerprint, now)
	s.markDirtyLocked()
	behavior := s.behaviors[key]
	if sticky && !s.approvedLocked(key) {
		return StateNovel
	}
	if s.approvedLocked(key) {
		return StateNormal
	}
	if now.Sub(meta.FirstSeen) < s.learnWindow {
		return StateLearning
	}
	if behavior != nil && behavior.Learned {
		return StateNormal
	}
	return StateNovel
}

// Observe, davranışı kaydeder ve uygunsa gecikmeli öğrenme adayı oluşturur.
// Dönen opaque candidate key event'e taşınır; boşsa otomatik öğrenme yoktur.
func (s *Store) Observe(obs Observation) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	obs.Key = normalizeKey(obs.Key)
	if s.closed || !s.enabled || s.storeError != nil || !validKey(obs.Key) || obs.Key.Qualifier == "*" {
		return ""
	}
	now := s.now()
	s.commitDueLocked(now)
	s.touchFingerprintLocked(obs.Key.Fingerprint, now)
	b := s.observeBehaviorLocked(obs.Key, now)
	s.markDirtyLocked()

	// Yalnız başarı kanıtı olan event otomatik öğrenme adayıdır.
	if obs.Outcome != OutcomeSuccess || strings.TrimSpace(obs.Generation) == "" {
		return ""
	}
	candidate := makeCandidateKey(obs.Generation, obs.Key)
	if obs.Sticky || s.approvedLocked(obs.Key) || b.Learned {
		return ""
	}
	if _, blocked := s.vetoed[candidate]; blocked {
		return candidate
	}
	if _, exists := s.pending[candidate]; exists {
		return candidate
	}

	bucket := now.UnixNano() / s.bucketWidth.Nanoseconds()
	// Yalnız önceki commit'ten farklı generation VE farklı zaman kovası N=2
	// kanıtına katkı verir. Count/last_seen yine yukarıda güncellenmiştir.
	if b.Generations > 0 && (b.LastGeneration == obs.Generation || b.LastQualifyingBucket == bucket) {
		return candidate
	}
	s.pending[candidate] = pendingCandidate{
		ID: candidate, Key: obs.Key, Generation: obs.Generation,
		Bucket: bucket, ObservedAt: now, Due: now.Add(s.commitDelay),
	}
	return candidate
}

// Veto, alarm/korelasyonun taşıdığı candidate key'leri senkron ve kayıpsız
// biçimde öğrenme dışına iter. Aynı generation tekrar event üretse de aday
// oturum boyunca yeniden kurulmaz.
func (s *Store) Veto(keys ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		if key == "" {
			continue
		}
		delete(s.pending, key)
		s.vetoed[key] = struct{}{}
	}
	// Aynı mutex yarışında veto, zamanı gelmiş commit'ten önce kazanır.
	if s.enabled && s.storeError == nil {
		if s.commitDueLocked(s.now()) > 0 {
			s.markDirtyLocked()
		}
	}
}

// Approve, sticky dahil belirli fp/class/qualifier davranışını normal yapar.
// Kullanıcı onayı veto ve learning penceresinden üstündür.
func (s *Store) Approve(key Key) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key = normalizeKey(key)
	if s.closed || s.storeError != nil || !validKey(key) || key.Qualifier == "*" {
		return false
	}
	s.touchFingerprintLocked(key.Fingerprint, s.now())
	b := s.ensureBehaviorLocked(key)
	b.Approved = true
	for id, candidate := range s.pending {
		if candidate.Key == key || (key.Qualifier == "*" &&
			candidate.Key.Fingerprint == key.Fingerprint && candidate.Key.Class == key.Class) {
			delete(s.pending, id)
		}
	}
	s.markDirtyLocked()
	return true
}

// Unapprove, exact davranış için verilmiş kullanıcı güven kararını geri alır.
// Öğrenilmiş low/medium davranış kaydı korunur; sticky davranış tekrar novel olur.
func (s *Store) Unapprove(key Key) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key = normalizeKey(key)
	if s.closed || s.storeError != nil || !validKey(key) {
		return false
	}
	b := s.behaviors[key]
	if b == nil || !b.Approved {
		return false
	}
	b.Approved = false
	s.markDirtyLocked()
	return true
}

// CommitDue, timer/goroutine açmadan zamanı gelmiş adayları işler. Observe,
// Lookup ve Veto da kendi girişlerinde bunu çağırır.
func (s *Store) CommitDue() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled || s.storeError != nil {
		return 0
	}
	committed := s.commitDueLocked(s.now())
	if committed > 0 {
		s.markDirtyLocked()
	}
	return committed
}

func (s *Store) SetEnabled(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = enabled
	if enabled {
		s.scheduleFlushLocked()
	}
	s.signalChangedLocked()
}

// SetError, B2 disk/queue katmanının fail-safe error durumunu enjekte etmesi
// içindir. nil hata durumu temizler.
func (s *Store) SetError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && s.errorStatus == healthCorrupt {
		return
	}
	s.storeError = err
	if err == nil {
		s.errorStatus = ""
		s.scheduleFlushLocked()
	} else {
		s.errorStatus = healthError
	}
	s.signalChangedLocked()
}

func (s *Store) Pending() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.pending)
}

func (s *Store) Snapshot() (map[string]FPMeta, []Behavior) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	meta := make(map[string]FPMeta, len(s.fpMeta))
	for fp, value := range s.fpMeta {
		meta[fp] = *value
	}
	behaviors := make([]Behavior, 0, len(s.behaviors))
	for _, value := range s.behaviors {
		behaviors = append(behaviors, *value)
	}
	sort.Slice(behaviors, func(i, j int) bool {
		if behaviors[i].Key.Fingerprint != behaviors[j].Key.Fingerprint {
			return behaviors[i].Key.Fingerprint < behaviors[j].Key.Fingerprint
		}
		if behaviors[i].Key.Class != behaviors[j].Key.Class {
			return behaviors[i].Key.Class < behaviors[j].Key.Class
		}
		return behaviors[i].Key.Qualifier < behaviors[j].Key.Qualifier
	})
	return meta, behaviors
}

func (s *Store) touchFingerprintLocked(fp string, now time.Time) *FPMeta {
	meta := s.fpMeta[fp]
	if meta == nil {
		meta = &FPMeta{FirstSeen: now, LastSeen: now}
		s.fpMeta[fp] = meta
		s.fpNodes[fp] = s.fpLRU.PushFront(fp)
	} else {
		meta.LastSeen = now
		if node := s.fpNodes[fp]; node != nil {
			s.fpLRU.MoveToFront(node)
		}
	}
	for s.fpLRU.Len() > s.maxFP {
		s.evictOldestLocked()
	}
	return meta
}

func (s *Store) evictOldestLocked() {
	node := s.fpLRU.Back()
	if node == nil {
		return
	}
	fp := node.Value.(string)
	s.fpLRU.Remove(node)
	delete(s.fpNodes, fp)
	delete(s.fpMeta, fp)
	for key := range s.behaviors {
		if key.Fingerprint == fp {
			delete(s.behaviors, key)
		}
	}
	for id, candidate := range s.pending {
		if candidate.Key.Fingerprint == fp {
			delete(s.pending, id)
		}
	}
	s.evictions++
}

func (s *Store) ensureBehaviorLocked(key Key) *Behavior {
	b := s.behaviors[key]
	if b == nil {
		b = &Behavior{Key: key}
		s.behaviors[key] = b
	}
	return b
}

func (s *Store) observeBehaviorLocked(key Key, now time.Time) *Behavior {
	b := s.ensureBehaviorLocked(key)
	if b.FirstSeen.IsZero() {
		b.FirstSeen = now
	}
	b.LastSeen = now
	b.Count++
	return b
}

func (s *Store) commitDueLocked(now time.Time) int {
	due := make([]pendingCandidate, 0)
	for _, candidate := range s.pending {
		if !candidate.Due.After(now) {
			due = append(due, candidate)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if !due[i].ObservedAt.Equal(due[j].ObservedAt) {
			return due[i].ObservedAt.Before(due[j].ObservedAt)
		}
		return due[i].ID < due[j].ID
	})
	committed := 0
	for _, candidate := range due {
		delete(s.pending, candidate.ID)
		if _, blocked := s.vetoed[candidate.ID]; blocked {
			continue
		}
		b := s.behaviors[candidate.Key]
		if b == nil || s.approvedLocked(candidate.Key) || b.Learned {
			continue
		}
		if b.Generations > 0 &&
			(b.LastGeneration == candidate.Generation || b.LastQualifyingBucket == candidate.Bucket) {
			continue
		}
		b.Generations++
		b.LastGeneration = candidate.Generation
		b.LastQualifyingBucket = candidate.Bucket
		if b.Generations >= 2 {
			b.Learned = true
		}
		committed++
	}
	return committed
}

func (s *Store) approvedLocked(key Key) bool {
	behavior := s.behaviors[key]
	return behavior != nil && behavior.Approved && key.Qualifier != "*"
}

func validFingerprint(fp string) bool {
	return fp != "" && fp == strings.TrimSpace(fp) && fp != "unknown"
}

func validKey(key Key) bool {
	return validFingerprint(key.Fingerprint) && strings.TrimSpace(key.Class) != "" &&
		key.Class == strings.TrimSpace(key.Class) && strings.TrimSpace(key.Qualifier) != "" &&
		key.Qualifier == strings.TrimSpace(key.Qualifier)
}

func normalizeKey(key Key) Key {
	key.Fingerprint = strings.TrimSpace(key.Fingerprint)
	key.Class = strings.TrimSpace(key.Class)
	key.Qualifier = strings.TrimSpace(key.Qualifier)
	return key
}

func makeCandidateKey(generation string, key Key) string {
	sum := sha256.Sum256([]byte(generation + "\x00" + key.Fingerprint + "\x00" + key.Class + "\x00" + key.Qualifier))
	return hex.EncodeToString(sum[:])
}
