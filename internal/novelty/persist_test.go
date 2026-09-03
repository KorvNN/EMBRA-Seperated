package novelty

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func flushTestStore(t *testing.T, store *Store) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.Flush(ctx); err != nil {
		t.Fatalf("store flush: %v", err)
	}
}

func TestPersistenceSurvivesRestartWithStrictPermissions(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0).Truncate(time.Hour)}
	path := filepath.Join(t.TempDir(), "nested", "novelty.json")
	key := baseKey()
	store := New(Config{PersistPath: path, Now: clock.Now})

	store.RecordFingerprint(key.Fingerprint)
	store.Observe(Observation{Key: key, Generation: "10:1", Outcome: OutcomeSuccess})
	clock.Add(35 * time.Second)
	store.CommitDue()
	clock.Add(time.Hour)
	store.Observe(Observation{Key: key, Generation: "11:2", Outcome: OutcomeSuccess})
	clock.Add(35 * time.Second)
	store.CommitDue()
	wildcard := Key{Fingerprint: key.Fingerprint, Class: key.Class, Qualifier: "*"}
	if !store.Approve(wildcard) {
		t.Fatal("wildcard onayı başarısız")
	}
	flushTestStore(t, store)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("novelty store mode=%#o, beklenen 0600", got)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := New(Config{PersistPath: path, Now: clock.Now})
	defer reopened.Close()
	meta, behaviors := reopened.Snapshot()
	if len(meta) != 1 || len(behaviors) != 2 {
		t.Fatalf("restart durumu eksik: meta=%d behaviors=%d", len(meta), len(behaviors))
	}
	exact := behaviorFor(t, reopened, key)
	if !exact.Learned || exact.Generations != 2 || exact.Count != 2 {
		t.Fatalf("öğrenilmiş davranış korunmadı: %+v", exact)
	}
	if state := reopened.Lookup(key, true); state != StateNormal {
		t.Fatalf("wildcard onay restart sonrası kayıp: %q", state)
	}
	if health := reopened.Health(); health.Status != healthOK || !health.Persisted {
		t.Fatalf("restart health yanlış: %+v", health)
	}
}

func TestCorruptFileIsQuarantinedUntilReset(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 123)}
	dir := t.TempDir()
	path := filepath.Join(dir, "novelty.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"fp_meta":`), 0o644); err != nil {
		t.Fatal(err)
	}
	store := New(Config{PersistPath: path, Now: clock.Now})
	defer store.Close()

	health := store.Health()
	if health.Status != healthCorrupt || !errors.Is(store.storeError, ErrCorrupt) {
		t.Fatalf("bozuk dosya fail-safe olmadı: %+v err=%v", health, store.storeError)
	}
	if state := store.Lookup(baseKey(), false); state != StateError {
		t.Fatalf("corrupt store lookup=%q", state)
	}
	store.SetError(nil)
	if store.Health().Status != healthCorrupt {
		t.Fatal("corrupt durum Reset olmadan temizlendi")
	}
	if store.Approve(baseKey()) {
		t.Fatal("corrupt store onay kabul etti")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bozuk asıl dosya yerinde kaldı: %v", err)
	}
	matches, err := filepath.Glob(path + ".corrupt-*")
	if err != nil || len(matches) != 1 {
		t.Fatalf("karantina dosyası bulunamadı: matches=%v err=%v", matches, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.Reset(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if health := store.Health(); health.Status != healthOK || health.Fingerprints != 0 || health.Behaviors != 0 {
		t.Fatalf("reset health yanlış: %+v", health)
	}
	if _, _, corrupt, err := readDiskFile(path); err != nil || corrupt {
		t.Fatalf("reset geçerli şema yazmadı: corrupt=%v err=%v", corrupt, err)
	}
}

func TestFingerprintLRUEvictsBehaviorAndPersistsBound(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	path := filepath.Join(t.TempDir(), "novelty.json")
	store := New(Config{PersistPath: path, MaxFingerprints: 2, Now: clock.Now})
	keyA := Key{Fingerprint: "1:1:1@1", Class: "rawsock", Qualifier: "sock_raw"}
	store.Observe(Observation{Key: keyA, Generation: "1:1", Outcome: OutcomeSuccess})
	clock.Add(time.Second)
	store.RecordFingerprint("2:2:2@2")
	clock.Add(time.Second)
	store.RecordFingerprint("3:3:3@3")

	meta, behaviors := store.Snapshot()
	if len(meta) != 2 || len(behaviors) != 0 {
		t.Fatalf("LRU sınırı/bağlı behavior temizliği yanlış: meta=%v behaviors=%v", meta, behaviors)
	}
	if _, exists := meta[keyA.Fingerprint]; exists {
		t.Fatal("en eski fingerprint evict edilmedi")
	}
	if health := store.Health(); health.Evictions != 1 || health.Fingerprints != 2 || health.Pending != 0 {
		t.Fatalf("LRU health yanlış: %+v", health)
	}
	flushTestStore(t, store)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := New(Config{PersistPath: path, MaxFingerprints: 2, Now: clock.Now})
	defer reopened.Close()
	meta, _ = reopened.Snapshot()
	if len(meta) != 2 {
		t.Fatalf("LRU sınırı restart sonrası korunmadı: %d", len(meta))
	}
}

func TestWildcardApprovalCoversClassWithoutLearning(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := newTestStore(clock)
	wildcard := Key{Fingerprint: "4:4:4@4", Class: "file_open", Qualifier: "*"}
	if !store.Approve(wildcard) {
		t.Fatal("wildcard onayı reddedildi")
	}
	exact := Key{Fingerprint: wildcard.Fingerprint, Class: wildcard.Class, Qualifier: "/etc/shadow"}
	if state := store.Lookup(exact, true); state != StateNormal {
		t.Fatalf("wildcard sticky sonucu normal yapmadı: %q", state)
	}
	if candidate := store.Observe(Observation{Key: exact, Generation: "40:1", Outcome: OutcomeSuccess}); candidate != "" || store.Pending() != 0 {
		t.Fatalf("wildcard onaylı davranış öğrenme adayı oldu: %q", candidate)
	}
}

func TestFlushFailureMovesStoreToError(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "novelty.json")
	store := New(Config{PersistPath: path})
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root, []byte("parent artık dosya"), 0o600); err != nil {
		t.Fatal(err)
	}
	store.RecordFingerprint("5:5:5@5")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := store.Flush(ctx)
	if err == nil || !strings.Contains(err.Error(), "flush") {
		t.Fatalf("flush hatası görünmedi: %v", err)
	}
	if health := store.Health(); health.Status != healthError || health.FlushErrors != 1 {
		t.Fatalf("flush health'e yansımadı: %+v", health)
	}
	if state := store.Lookup(baseKey(), false); state != StateError {
		t.Fatalf("flush hatası sonrası lookup=%q", state)
	}
	if err := store.Close(); err == nil {
		t.Fatal("Close kalıcılık hatasını yuttu")
	}
}

func TestFlushQueueFullIsFailSafe(t *testing.T) {
	store := New(Config{})
	store.persistPath = filepath.Join(t.TempDir(), "novelty.json")
	store.flushQueue <- struct{}{}
	store.mu.Lock()
	store.revision++
	store.scheduleFlushLocked()
	store.mu.Unlock()

	health := store.Health()
	if health.Status != healthError || health.QueueFull != 1 {
		t.Fatalf("dolu kuyruk fail-safe değil: %+v", health)
	}
}
