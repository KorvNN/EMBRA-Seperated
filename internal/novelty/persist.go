package novelty

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	schemaVersion   = 1
	maxStoreBytes   = 16 << 20
	healthOK        = "ok"
	healthDisabled  = "disabled"
	healthError     = "error"
	healthCorrupt   = "corrupt"
	closeFlushLimit = 5 * time.Second
)

var ErrCorrupt = errors.New("novelty store bozuk")

// Health, /api/health için kalıcılık durumunu özetler.
type Health struct {
	Status       string `json:"status"`
	Persisted    bool   `json:"persisted"`
	Pending      int    `json:"pending"`
	QueueDepth   int    `json:"queue_depth"`
	FlushErrors  uint64 `json:"flush_errors"`
	QueueFull    uint64 `json:"queue_full"`
	Evictions    uint64 `json:"evictions"`
	Fingerprints int    `json:"fingerprints"`
	Behaviors    int    `json:"behaviors"`
	Error        string `json:"error,omitempty"`
}

type diskFile struct {
	Version   int               `json:"version"`
	SavedAt   time.Time         `json:"saved_at"`
	FPMeta    map[string]FPMeta `json:"fp_meta"`
	Behaviors []Behavior        `json:"behaviors"`
}

// DefaultPath, root için sistem durum dizinini; normal kullanıcı için XDG'nin
// geleneksel ~/.local/state karşılığını kullanır.
func DefaultPath() (string, error) {
	if os.Geteuid() == 0 {
		return "/var/lib/embra/novelty.json", nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("kullanıcı home dizini: %w", err)
	}
	return filepath.Join(home, ".local", "state", "embra", "novelty.json"), nil
}

func (s *Store) initializePersistence() {
	if s.persistPath == "" {
		return
	}
	if err := s.load(); err != nil {
		s.storeError = err
		if errors.Is(err, ErrCorrupt) {
			s.errorStatus = healthCorrupt
		} else {
			s.errorStatus = healthError
		}
	}
	s.workerStarted = true
	go s.runFlushWorker()
	s.scheduleFlushLocked()
}

func (s *Store) load() error {
	file, exists, corrupt, err := readDiskFile(s.persistPath)
	if err != nil {
		if corrupt {
			quarantined, quarantineErr := quarantineFile(s.persistPath, s.now())
			if quarantineErr != nil {
				return fmt.Errorf("%w: %v; karantina başarısız: %v", ErrCorrupt, err, quarantineErr)
			}
			return fmt.Errorf("%w: %v; karantina=%s", ErrCorrupt, err, quarantined)
		}
		return err
	}
	if !exists {
		return nil
	}
	if err := os.Chmod(s.persistPath, 0o600); err != nil {
		return fmt.Errorf("novelty store izni 0600 yapılamadı: %w", err)
	}

	s.fpMeta = make(map[string]*FPMeta, len(file.FPMeta))
	s.behaviors = make(map[Key]*Behavior, len(file.Behaviors))
	for fp, meta := range file.FPMeta {
		copyMeta := meta
		s.fpMeta[fp] = &copyMeta
	}
	legacyApproval := false
	for _, behavior := range file.Behaviors {
		copyBehavior := behavior
		if copyBehavior.Approved {
			copyBehavior.Approved = false
			legacyApproval = true
		}
		s.behaviors[behavior.Key] = &copyBehavior
	}
	s.rebuildLRULocked()
	if s.fpLRU.Len() > s.maxFP {
		for s.fpLRU.Len() > s.maxFP {
			s.evictOldestLocked()
		}
		s.revision++
	}
	if legacyApproval {
		s.revision++
	}
	return nil
}

func readDiskFile(path string) (diskFile, bool, bool, error) {
	var out diskFile
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, false, false, nil
	}
	if err != nil {
		return out, false, false, fmt.Errorf("novelty store stat: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return out, true, false, fmt.Errorf("novelty store normal dosya değil: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return out, true, false, fmt.Errorf("novelty store açma: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStoreBytes+1))
	if err != nil {
		return out, true, false, fmt.Errorf("novelty store okuma: %w", err)
	}
	if len(data) > maxStoreBytes {
		return out, true, true, fmt.Errorf("dosya %d byte sınırını aşıyor", maxStoreBytes)
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, true, true, fmt.Errorf("JSON çözümlenemedi: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return out, true, true, err
	}
	if err := validateDiskFile(out); err != nil {
		return out, true, true, err
	}
	return out, true, false, nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("JSON sonunda ek değer var")
		}
		return fmt.Errorf("JSON sonu okunamadı: %w", err)
	}
	return nil
}

func validateDiskFile(file diskFile) error {
	if file.Version != schemaVersion {
		return fmt.Errorf("desteklenmeyen şema version=%d", file.Version)
	}
	for fp, meta := range file.FPMeta {
		if !validFingerprint(fp) || meta.FirstSeen.IsZero() || meta.LastSeen.Before(meta.FirstSeen) {
			return fmt.Errorf("geçersiz fpMeta kaydı: %q", fp)
		}
	}
	seen := make(map[Key]struct{}, len(file.Behaviors))
	for _, behavior := range file.Behaviors {
		if !validKey(behavior.Key) {
			return fmt.Errorf("geçersiz behavior anahtarı: %+v", behavior.Key)
		}
		if _, ok := file.FPMeta[behavior.Key.Fingerprint]; !ok {
			return fmt.Errorf("fpMeta'sız behavior: %+v", behavior.Key)
		}
		if _, duplicate := seen[behavior.Key]; duplicate {
			return fmt.Errorf("tekrarlanan behavior: %+v", behavior.Key)
		}
		seen[behavior.Key] = struct{}{}
		if behavior.Count > 0 && (behavior.FirstSeen.IsZero() || behavior.LastSeen.Before(behavior.FirstSeen)) {
			return fmt.Errorf("geçersiz behavior zamanları: %+v", behavior.Key)
		}
		if behavior.Generations < 0 || behavior.Generations > 2 {
			return fmt.Errorf("geçersiz generation sayısı: %+v", behavior.Key)
		}
	}
	return nil
}

func quarantineFile(path string, now time.Time) (string, error) {
	quarantined := path + ".corrupt-" + now.UTC().Format("20060102T150405.000000000Z")
	if err := os.Rename(path, quarantined); err != nil {
		return "", err
	}
	if err := os.Chmod(quarantined, 0o600); err != nil {
		return "", err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return "", err
	}
	return quarantined, nil
}

func (s *Store) rebuildLRULocked() {
	s.fpLRU.Init()
	s.fpNodes = make(map[string]*list.Element, len(s.fpMeta))
	fps := make([]string, 0, len(s.fpMeta))
	for fp := range s.fpMeta {
		fps = append(fps, fp)
	}
	sort.Slice(fps, func(i, j int) bool {
		left, right := s.fpMeta[fps[i]], s.fpMeta[fps[j]]
		if left.LastSeen.Equal(right.LastSeen) {
			return fps[i] < fps[j]
		}
		return left.LastSeen.Before(right.LastSeen)
	})
	for _, fp := range fps {
		s.fpNodes[fp] = s.fpLRU.PushFront(fp)
	}
}

func (s *Store) markDirtyLocked() {
	s.revision++
	s.scheduleFlushLocked()
}

func (s *Store) scheduleFlushLocked() {
	if s.persistPath == "" || s.closed || s.storeError != nil || s.flushQueued ||
		s.revision <= s.persistedRevision {
		return
	}
	select {
	case s.flushQueue <- struct{}{}:
		s.flushQueued = true
	default:
		s.queueFull++
		s.failLocked(healthError, errors.New("novelty flush kuyruğu dolu"))
	}
}

func (s *Store) runFlushWorker() {
	defer close(s.workerDone)
	for {
		select {
		case <-s.flushQueue:
			s.flushOne()
		case <-s.stopWorker:
			return
		}
	}
}

func (s *Store) flushOne() {
	s.mu.Lock()
	if s.storeError != nil {
		s.flushQueued = false
		s.signalChangedLocked()
		s.mu.Unlock()
		return
	}
	target := s.revision
	file := s.diskFileLocked()
	s.mu.Unlock()

	data, err := json.MarshalIndent(file, "", "  ")
	if err == nil {
		s.persistMu.Lock()
		err = writeAtomic(s.persistPath, data)
		s.persistMu.Unlock()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.flushErrors++
		s.flushQueued = false
		s.failLocked(healthError, fmt.Errorf("novelty store flush: %w", err))
		return
	}
	if target > s.persistedRevision {
		s.persistedRevision = target
	}
	if s.revision > target {
		select {
		case s.flushQueue <- struct{}{}:
			// flushQueued true kalır; yeni iş sırada.
		default:
			s.queueFull++
			s.flushQueued = false
			s.failLocked(healthError, errors.New("novelty flush kuyruğu dolu"))
			return
		}
	} else {
		s.flushQueued = false
	}
	s.signalChangedLocked()
}

func (s *Store) diskFileLocked() diskFile {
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
	return diskFile{Version: schemaVersion, SavedAt: s.now(), FPMeta: meta, Behaviors: behaviors}
}

func writeAtomic(path string, data []byte) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(parent, ".novelty-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	return syncDir(parent)
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *Store) failLocked(status string, err error) {
	s.storeError = err
	s.errorStatus = status
	s.signalChangedLocked()
}

func (s *Store) signalChangedLocked() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// Flush, çağrı anındaki tüm kalıcı değişiklikler fsync+rename tamamlanana dek
// bekler. API yönetim işlemleri başarı dönmeden önce bunu kullanır.
func (s *Store) Flush(ctx context.Context) error {
	for {
		s.mu.Lock()
		if s.persistPath == "" {
			s.mu.Unlock()
			return nil
		}
		if s.closed {
			s.mu.Unlock()
			return errors.New("novelty store kapalı")
		}
		if s.storeError != nil {
			err := s.storeError
			s.mu.Unlock()
			return err
		}
		if s.persistedRevision >= s.revision {
			s.mu.Unlock()
			return nil
		}
		s.scheduleFlushLocked()
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

// Reset, corrupt/error dahil tüm öğrenilmiş durumu temizler ve boş, geçerli
// şemayı diske yazar. Corrupt durumundan çıkışın tek yönetim yoludur.
func (s *Store) Reset(ctx context.Context) error {
	s.mu.Lock()
	s.fpMeta = make(map[string]*FPMeta)
	s.fpLRU.Init()
	s.fpNodes = make(map[string]*list.Element)
	s.behaviors = make(map[Key]*Behavior)
	s.pending = make(map[string]pendingCandidate)
	s.vetoed = make(map[string]struct{})
	s.evictions = 0
	s.storeError = nil
	s.errorStatus = ""
	s.revision++
	s.scheduleFlushLocked()
	s.signalChangedLocked()
	s.mu.Unlock()
	return s.Flush(ctx)
}

func (s *Store) Health() Health {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.healthLocked()
}

func (s *Store) healthLocked() Health {
	status := healthOK
	if !s.enabled {
		status = healthDisabled
	}
	if s.storeError != nil {
		status = s.errorStatus
		if status == "" {
			status = healthError
		}
	}
	health := Health{
		Status: status, Persisted: s.persistPath != "", Pending: len(s.pending),
		QueueDepth: len(s.flushQueue), FlushErrors: s.flushErrors, QueueFull: s.queueFull,
		Evictions: s.evictions, Fingerprints: len(s.fpMeta), Behaviors: len(s.behaviors),
	}
	if s.storeError != nil {
		health.Error = s.storeError.Error()
	}
	return health
}

func (s *Store) Close() error {
	s.mu.RLock()
	alreadyClosed := s.closed
	s.mu.RUnlock()
	if alreadyClosed {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeFlushLimit)
	err := s.Flush(ctx)
	cancel()

	s.mu.Lock()
	if !s.closed {
		s.closed = true
		if s.workerStarted {
			close(s.stopWorker)
		}
	}
	started := s.workerStarted
	s.mu.Unlock()
	if started {
		<-s.workerDone
	}
	return err
}
