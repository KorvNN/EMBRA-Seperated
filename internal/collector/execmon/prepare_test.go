package execmon

import (
	"sync"
	"testing"

	"embra/internal/event"
)

func TestPrepareSecurityBeforeExecUsesLateIdentity(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[70001] = 1000
	fake.gens[70001] = fakeGeneration(70001, 1000, "fp-race")
	m := &Monitor{identities: newGenerationCache(fake, 8)}

	security := m.prepare(prepareInput{PID: 70001, PPID: 77, Kind: kindMount}, func() *event.Event {
		return &event.Event{PID: 70001, PPID: 77, Type: event.TypeMount, Fields: map[string]string{}}
	})
	if security == nil || security.Fields["fp"] != "fp-race" {
		t.Fatalf("security-before-exec geç kimlik alamadı: %+v", security)
	}
	if gen := m.identities.Lookup(70001); gen.Verification != VerificationLate || gen.Fingerprint != "fp-race" {
		t.Fatalf("geç kimlik cache'e yazılmadı: %+v", gen)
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
	m := &Monitor{identities: newGenerationCache(newFakeIdentityResolver(), 8)}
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
	// ikisinde de EMBRA self-PID conversion/identity'den önce elenir.
	if ev := m.prepare(prepareInput{PID: selfPID, PPID: 1, Kind: kindExec}, build); ev != nil {
		t.Fatalf("proc-ring self event yayınlandı: %+v", ev)
	}
	if ev := m.prepare(prepareInput{PID: selfPID, PPID: 1, Kind: kindOpen}, build); ev != nil {
		t.Fatalf("security-ring self event yayınlandı: %+v", ev)
	}
	if built != 0 || m.IdentityStats().Total != 0 {
		t.Fatalf("suppression sonrası aşama çalıştı: built=%d stats=%+v", built, m.IdentityStats())
	}
}

func TestPrepareNilEventSkipsIdentity(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[70002] = 2000
	fake.gens[70002] = fakeGeneration(70002, 2000, "fp-filtered")
	m := &Monitor{identities: newGenerationCache(fake, 8)}

	if ev := m.prepare(prepareInput{PID: 70002, PPID: 77, Kind: kindOpen}, func() *event.Event { return nil }); ev != nil {
		t.Fatalf("nil converter sonucu yayınlandı: %+v", ev)
	}
	if fake.resolveCalls[70002] != 0 {
		t.Fatalf("filtreli event identity'ye ulaştı: resolves=%d", fake.resolveCalls[70002])
	}
}

func TestPrepareConcurrentProcAndSecurityReaders(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[70003] = 3000
	fake.gens[70003] = fakeGeneration(70003, 3000, "fp-shared")
	m := &Monitor{identities: newGenerationCache(fake, 8)}
	m.identities.ObserveExec(70003, "/bin/shared")

	var wg sync.WaitGroup
	results := make(chan *event.Event, 200)
	for i := range 100 {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			results <- m.prepare(prepareInput{PID: 70003, PPID: 77, Kind: kindMassDel}, func() *event.Event {
				return &event.Event{PID: 70003, Type: event.TypeMassDelete, Fields: map[string]string{}}
			})
		}(i)
		go func(n int) {
			defer wg.Done()
			results <- m.prepare(prepareInput{PID: 70003, PPID: 77, Kind: kindMount}, func() *event.Event {
				return &event.Event{PID: 70003, Type: event.TypeMount, Fields: map[string]string{}}
			})
		}(i)
	}
	wg.Wait()
	close(results)

	count := 0
	for ev := range results {
		count++
		if ev == nil || ev.Fields["fp"] != "fp-shared" {
			t.Fatalf("iki reader farklı fingerprint gördü: %+v", ev)
		}
	}
	if count != 200 {
		t.Fatalf("hazırlanan event sayısı=%d, beklenen 200", count)
	}
}
