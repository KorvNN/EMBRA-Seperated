package novelty

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type testClock struct {
	mu  sync.RWMutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}
func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}
func (c *testClock) Set(value time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = value
}
func (c *testClock) Value() time.Time { return c.Now() }
func baseKey() Key                    { return Key{Fingerprint: "1:2:3@4", Class: "rawsock", Qualifier: "sock_raw"} }
func behaviorFor(t *testing.T, s *Store, key Key) Behavior {
	t.Helper()
	_, behaviors := s.Snapshot()
	for _, behavior := range behaviors {
		if behavior.Key == key {
			return behavior
		}
	}
	t.Fatalf("behavior bulunamadı: %+v", key)
	return Behavior{}
}

func newTestStore(clock *testClock) *Store {
	return New(Config{
		LearnWindow: 24 * time.Hour,
		BucketWidth: time.Hour,
		CommitDelay: 35 * time.Second,
		Now:         clock.Now,
	})
}

func TestLookupNormativePriorityTable(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	key := baseKey()
	tests := []struct {
		name   string
		setup  func(*Store, *testClock)
		key    Key
		sticky bool
		want   State
	}{
		{
			name: "disabled wins over error and unknown",
			setup: func(s *Store, _ *testClock) {
				s.SetError(errors.New("disk"))
				s.SetEnabled(false)
			},
			key: Key{}, want: StateDisabled,
		},
		{
			name: "error wins over unknown",
			setup: func(s *Store, _ *testClock) {
				s.SetError(errors.New("disk"))
			},
			key: Key{}, want: StateError,
		},
		{name: "unknown fingerprint", key: Key{Fingerprint: "unknown", Class: "bpf", Qualifier: "prog_load"}, want: StateUnknown},
		{name: "sticky first sight is novel", key: key, sticky: true, want: StateNovel},
		{
			name: "approved beats sticky and learning",
			setup: func(s *Store, _ *testClock) {
				s.Approve(key)
			},
			key: key, sticky: true, want: StateNormal,
		},
		{
			name: "learning beats learned",
			setup: func(s *Store, c *testClock) {
				s.Lookup(key, false)
				s.mu.Lock()
				now := c.Now()
				s.behaviors[key] = &Behavior{Key: key, FirstSeen: now, LastSeen: now, Learned: true}
				s.mu.Unlock()
			},
			key: key, want: StateLearning,
		},
		{
			name: "learned after window is normal",
			setup: func(s *Store, c *testClock) {
				s.Lookup(key, false)
				s.mu.Lock()
				now := c.Now()
				s.behaviors[key] = &Behavior{Key: key, FirstSeen: now, LastSeen: now, Learned: true}
				s.mu.Unlock()
				c.Add(24 * time.Hour)
			},
			key: key, want: StateNormal,
		},
		{
			name: "unlearned after window is novel",
			setup: func(s *Store, c *testClock) {
				s.Lookup(key, false)
				c.Add(24 * time.Hour)
			},
			key: key, want: StateNovel,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &testClock{now: start}
			store := newTestStore(clock)
			if tt.setup != nil {
				tt.setup(store, clock)
			}
			if got := store.Lookup(tt.key, tt.sticky); got != tt.want {
				t.Fatalf("state=%q, beklenen %q", got, tt.want)
			}
		})
	}
}

func TestRecordFingerprintStartsIndependentLearningWindow(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := newTestStore(clock)
	key := baseKey()

	if !store.RecordFingerprint(key.Fingerprint) {
		t.Fatal("process_exec fingerprint'i kaydedilmedi")
	}
	if meta, behaviors := store.Snapshot(); len(meta) != 1 || len(behaviors) != 0 {
		t.Fatalf("fpMeta behavior'dan bağımsız değil: meta=%d behaviors=%d", len(meta), len(behaviors))
	}
	clock.Add(25 * time.Hour)
	if state := store.Lookup(key, false); state != StateNovel {
		t.Fatalf("ilk security event fp yaşını sıfırladı: state=%q", state)
	}
	if store.RecordFingerprint("unknown") {
		t.Fatal("unknown fingerprint kaydedildi")
	}
}

func TestN2RequiresDifferentGenerationAndHourBucket(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0).Truncate(time.Hour)}
	store := newTestStore(clock)
	key := baseKey()

	if state := store.Lookup(key, false); state != StateLearning {
		t.Fatalf("ilk state=%q", state)
	}
	first := store.Observe(Observation{Key: key, Generation: "10:100", Outcome: OutcomeSuccess})
	if first == "" || store.Pending() != 1 {
		t.Fatalf("ilk aday kurulmadı: key=%q pending=%d", first, store.Pending())
	}
	clock.Add(35 * time.Second)
	if committed := store.CommitDue(); committed != 1 {
		t.Fatalf("ilk aday commit=%d", committed)
	}
	b := behaviorFor(t, store, key)
	if b.Generations != 1 || b.Learned {
		t.Fatalf("N=1 öğrenmemeli: %+v", b)
	}

	// Farklı generation ama son qualifying bucket ile aynı saat de sayılmaz.
	clock.Set(clock.Value().Truncate(time.Hour).Add(20 * time.Minute))
	store.Observe(Observation{Key: key, Generation: "11:200", Outcome: OutcomeSuccess})
	if store.Pending() != 0 {
		t.Fatal("aynı saat kovası ikinci kanıt olmamalı")
	}

	// Aynı generation sonraki saatte bile ikinci kanıt değildir.
	clock.Add(time.Hour)
	store.Observe(Observation{Key: key, Generation: "10:100", Outcome: OutcomeSuccess})
	if store.Pending() != 0 {
		t.Fatal("aynı generation yeniden aday olmamalı")
	}

	second := store.Observe(Observation{Key: key, Generation: "11:200", Outcome: OutcomeSuccess})
	if second == "" || store.Pending() != 1 {
		t.Fatalf("ikinci bağımsız aday kurulmadı: %q", second)
	}
	clock.Add(35 * time.Second)
	store.CommitDue()
	b = behaviorFor(t, store, key)
	if b.Generations != 2 || !b.Learned {
		t.Fatalf("N=2 öğrenmedi: %+v", b)
	}
	// Öğrenilmiş olsa bile ilk 24 saatte normatif state learning'dir.
	if state := store.Lookup(key, false); state != StateLearning {
		t.Fatalf("öğrenme penceresi state'i=%q", state)
	}
	clock.Set(time.Unix(1_800_000_000, 0).Truncate(time.Hour).Add(24 * time.Hour))
	if state := store.Lookup(key, false); state != StateNormal {
		t.Fatalf("pencere sonrası state=%q", state)
	}
}

func TestStickyFirstDayAttackNeverAutoLearns(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := newTestStore(clock)
	key := Key{Fingerprint: "9:9:9@9", Class: "ptrace", Qualifier: "write"}

	if state := store.Lookup(key, true); state != StateNovel {
		t.Fatalf("ilk-gün sticky state=%q", state)
	}
	candidate := store.Observe(Observation{Key: key, Generation: "90:1", Outcome: OutcomeSuccess, Sticky: true})
	if candidate != "" || store.Pending() != 0 {
		t.Fatalf("sticky davranış otomatik öğrenme adayı olmamalı: key=%q pending=%d", candidate, store.Pending())
	}
	clock.Add(48 * time.Hour)
	store.CommitDue()
	if state := store.Lookup(key, true); state != StateNovel {
		t.Fatalf("sticky otomatik normalleşti: %q", state)
	}
	if !store.Approve(key) || store.Lookup(key, true) != StateNormal {
		t.Fatal("kullanıcı onayı sticky davranışı normal yapmadı")
	}
	if !store.Unapprove(key) || store.Lookup(key, true) != StateNovel {
		t.Fatal("exact onay kaldırılınca sticky davranış tekrar novel olmadı")
	}
	if store.Unapprove(key) {
		t.Fatal("olmayan onay ikinci kez kaldırıldı")
	}
}

func TestApprovalDoesNotCountAsObservation(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := newTestStore(clock)
	key := baseKey()
	if !store.Approve(key) {
		t.Fatal("onay reddedildi")
	}
	b := behaviorFor(t, store, key)
	if b.Count != 0 || !b.FirstSeen.IsZero() || !b.Approved {
		t.Fatalf("onay gözlem gibi kaydedildi: %+v", b)
	}
	clock.Add(time.Minute)
	store.Observe(Observation{Key: key, Generation: "1:1", Outcome: OutcomeSuccess})
	b = behaviorFor(t, store, key)
	if b.Count != 1 || !b.FirstSeen.Equal(clock.Value()) {
		t.Fatalf("ilk gerçek gözlem yanlış kaydedildi: %+v", b)
	}
}

func TestOnlySuccessfulOutcomeCanBecomeCandidate(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := newTestStore(clock)
	key := baseKey()
	for _, outcome := range []string{"", "failed", "denied"} {
		if candidate := store.Observe(Observation{Key: key, Generation: "1:1", Outcome: outcome}); candidate != "" {
			t.Errorf("outcome=%q candidate üretti: %s", outcome, candidate)
		}
	}
	if store.Pending() != 0 {
		t.Fatalf("başarısız/outcome'suz event pending üretti: %d", store.Pending())
	}
	b := behaviorFor(t, store, key)
	if b.Count != 3 || b.Learned || b.Generations != 0 {
		t.Fatalf("telemetri kaydı/öğrenme ayrımı yanlış: %+v", b)
	}
}

func TestVetoPreventsDelayedCommitAndReschedule(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0).Truncate(time.Hour)}
	store := newTestStore(clock)
	key := baseKey()
	candidate := store.Observe(Observation{Key: key, Generation: "20:1", Outcome: OutcomeSuccess})
	if candidate == "" || store.Pending() != 1 {
		t.Fatal("aday kurulmadı")
	}
	store.Veto(candidate)
	clock.Add(time.Minute)
	if committed := store.CommitDue(); committed != 0 || store.Pending() != 0 {
		t.Fatalf("veto edilen aday commit oldu: committed=%d pending=%d", committed, store.Pending())
	}
	store.Observe(Observation{Key: key, Generation: "20:1", Outcome: OutcomeSuccess})
	if store.Pending() != 0 {
		t.Fatal("veto edilen generation yeniden pending oldu")
	}
	b := behaviorFor(t, store, key)
	if b.Generations != 0 || b.Learned {
		t.Fatalf("veto poisoning'i önlemedi: %+v", b)
	}
}

func TestVetoWinsAtCommitDeadline(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0).Truncate(time.Hour)}
	store := newTestStore(clock)
	key := baseKey()
	candidate := store.Observe(Observation{Key: key, Generation: "20:2", Outcome: OutcomeSuccess})
	clock.Add(35 * time.Second)

	store.Veto(candidate)
	b := behaviorFor(t, store, key)
	if b.Generations != 0 || b.Learned || store.Pending() != 0 {
		t.Fatalf("deadline'daki veto commit'ten sonra işlendi: %+v pending=%d", b, store.Pending())
	}
}

func TestDisabledAndErrorPausePendingCommits(t *testing.T) {
	for _, tt := range []struct {
		name  string
		pause func(*Store)
		open  func(*Store)
		state State
	}{
		{name: "disabled", pause: func(s *Store) { s.SetEnabled(false) }, open: func(s *Store) { s.SetEnabled(true) }, state: StateDisabled},
		{name: "error", pause: func(s *Store) { s.SetError(errors.New("disk")) }, open: func(s *Store) { s.SetError(nil) }, state: StateError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clock := &testClock{now: time.Unix(1_800_000_000, 0).Truncate(time.Hour)}
			store := newTestStore(clock)
			key := baseKey()
			store.Observe(Observation{Key: key, Generation: "30:1", Outcome: OutcomeSuccess})
			tt.pause(store)
			clock.Add(time.Minute)
			if got := store.Lookup(key, false); got != tt.state {
				t.Fatalf("pause state=%q, beklenen=%q", got, tt.state)
			}
			if committed := store.CommitDue(); committed != 0 {
				t.Fatalf("pause sırasında commit=%d", committed)
			}
			if b := behaviorFor(t, store, key); b.Generations != 0 {
				t.Fatalf("pause sırasında öğrenildi: %+v", b)
			}

			tt.open(store)
			if committed := store.CommitDue(); committed != 1 {
				t.Fatalf("store açılınca bekleyen aday commit=%d", committed)
			}
		})
	}
}

func TestCandidateKeyIsStableAndTupleSpecific(t *testing.T) {
	key := baseKey()
	a := makeCandidateKey("1:2", key)
	b := makeCandidateKey("1:2", key)
	c := makeCandidateKey("1:3", key)
	if a != b || a == c || len(a) != 64 {
		t.Fatalf("candidate key kararlı/özgül değil: a=%q b=%q c=%q", a, b, c)
	}
}

func TestStoreConcurrentLookupObserveAndVeto(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := newTestStore(clock)
	key := baseKey()

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			store.Lookup(key, false)
			candidate := store.Observe(Observation{
				Key: key, Generation: time.Unix(int64(n+1), 0).String(), Outcome: OutcomeSuccess,
			})
			if n%2 == 0 {
				store.Veto(candidate)
			}
		}(i)
	}
	wg.Wait()
	if _, behaviors := store.Snapshot(); len(behaviors) != 1 {
		t.Fatalf("eşzamanlı erişim behavior çoğalttı: %d", len(behaviors))
	}
}

func TestSnapshotIsIsolated(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := newTestStore(clock)
	key := baseKey()
	store.Observe(Observation{Key: key, Generation: "1:1", Outcome: OutcomeSuccess})
	meta, behaviors := store.Snapshot()
	copyMeta := meta[key.Fingerprint]
	copyMeta.FirstSeen = time.Time{}
	meta[key.Fingerprint] = copyMeta
	behaviors[0].Approved = true

	meta2, behaviors2 := store.Snapshot()
	if meta2[key.Fingerprint].FirstSeen.IsZero() || behaviors2[0].Approved {
		t.Fatal("snapshot iç durumu değiştirdi")
	}
}
