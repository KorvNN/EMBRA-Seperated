package execmon

import (
	"sync"
	"testing"

	"embra/internal/event"
)

type scoredCall struct {
	eventFP string
	gen     Generation
}

type recordingScorer struct {
	mu    sync.Mutex
	calls []scoredCall
}

func (s *recordingScorer) Prepare(ev *event.Event, gen Generation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, scoredCall{eventFP: ev.Fields["fp"], gen: gen})
}

func (s *recordingScorer) snapshot() []scoredCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]scoredCall, len(s.calls))
	copy(out, s.calls)
	return out
}

func TestPrepareSecurityBeforeExecUsesLateIdentity(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[70001] = 1000
	fake.gens[70001] = fakeGeneration(70001, 1000, "fp-race")
	scorer := &recordingScorer{}
	m := &Monitor{identities: newGenerationCache(fake, 8), scorer: scorer}

	security := m.prepare(prepareInput{PID: 70001, PPID: 77, Kind: kindMount}, func() *event.Event {
		return &event.Event{PID: 70001, PPID: 77, Type: event.TypeMount, Fields: map[string]string{}}
	})
	if security == nil || security.Fields["fp"] != "fp-race" {
		t.Fatalf("security-before-exec geç kimlik alamadı: %+v", security)
	}
	calls := scorer.snapshot()
	if len(calls) != 1 || calls[0].gen.Verification != VerificationLate || calls[0].eventFP != "fp-race" {
		t.Fatalf("scorer identity sonrası çağrılmadı: %+v", calls)
	}

	execEv := m.prepare(prepareInput{PID: 70001, PPID: 77, Kind: kindExec, ExecPath: "/bin/tool"}, func() *event.Event {
		return &event.Event{PID: 70001, PPID: 77, Type: event.TypeProcessExec, Fields: map[string]string{}}
	})
	if execEv == nil || execEv.Fields["fp"] != "fp-race" ||
		execEv.Fields["fp_verification"] != string(VerificationVerified) {
		t.Fatalf("sonraki exec generation'ı doğrulamadı: %+v", execEv)
	}
	if fake.resolveCalls[70001] != 2 {
		t.Fatalf("late+exec çözüm sayısı=%d, beklenen 2", fake.resolveCalls[70001])
	}
}

func TestPrepareSuppressesBothRingPathsBeforeBuild(t *testing.T) {
	m := &Monitor{identities: newGenerationCache(newFakeIdentityResolver(), 8), scorer: &recordingScorer{}}
	t.Cleanup(func() {
		selfMu.Lock()
		delete(selfTree, selfPID)
		selfMu.Unlock()
	})
	built := 0
	build := func() *event.Event {
		built++
		return event.New(event.SourceEmbra, event.TypeFileOpen)
	}

	// Aynı prepare fonksiyonu proc ve security reader tarafından çağrılır;
	// ikisinde de EMBRA self-PID conversion/identity/scorer'dan önce elenir.
	if ev := m.prepare(prepareInput{PID: selfPID, PPID: 1, Kind: kindExec}, build); ev != nil {
		t.Fatalf("proc-ring self event yayınlandı: %+v", ev)
	}
	if ev := m.prepare(prepareInput{PID: selfPID, PPID: 1, Kind: kindOpen}, build); ev != nil {
		t.Fatalf("security-ring self event yayınlandı: %+v", ev)
	}
	if built != 0 || len(m.scorer.(*recordingScorer).snapshot()) != 0 || m.IdentityStats().Total != 0 {
		t.Fatalf("suppression sonrası aşama çalıştı: built=%d stats=%+v", built, m.IdentityStats())
	}
}

func TestPrepareNilEventSkipsIdentityAndScorer(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[70002] = 2000
	fake.gens[70002] = fakeGeneration(70002, 2000, "fp-filtered")
	scorer := &recordingScorer{}
	m := &Monitor{identities: newGenerationCache(fake, 8), scorer: scorer}

	if ev := m.prepare(prepareInput{PID: 70002, PPID: 77, Kind: kindOpen}, func() *event.Event { return nil }); ev != nil {
		t.Fatalf("nil converter sonucu yayınlandı: %+v", ev)
	}
	if fake.resolveCalls[70002] != 0 || len(scorer.snapshot()) != 0 {
		t.Fatalf("filtreli event identity/scorer'a ulaştı: resolves=%d calls=%+v",
			fake.resolveCalls[70002], scorer.snapshot())
	}
}

func TestPrepareConcurrentProcAndSecurityReaders(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[70003] = 3000
	fake.gens[70003] = fakeGeneration(70003, 3000, "fp-shared")
	scorer := &recordingScorer{}
	m := &Monitor{identities: newGenerationCache(fake, 8), scorer: scorer}
	m.identities.ObserveExec(70003, "/bin/shared")

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			m.prepare(prepareInput{PID: 70003, PPID: 77, Kind: kindMassDel}, func() *event.Event {
				return &event.Event{PID: 70003, Type: event.TypeMassDelete, Fields: map[string]string{}}
			})
		}(i)
		go func(n int) {
			defer wg.Done()
			m.prepare(prepareInput{PID: 70003, PPID: 77, Kind: kindMount}, func() *event.Event {
				return &event.Event{PID: 70003, Type: event.TypeMount, Fields: map[string]string{}}
			})
		}(i)
	}
	wg.Wait()

	calls := scorer.snapshot()
	if len(calls) != 200 {
		t.Fatalf("scorer çağrı sayısı=%d, beklenen 200", len(calls))
	}
	for _, call := range calls {
		if call.eventFP != "fp-shared" || call.gen.Fingerprint != "fp-shared" {
			t.Fatalf("iki reader farklı generation gördü: %+v", call)
		}
	}
}
