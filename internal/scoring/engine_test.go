package scoring

import (
	"testing"
	"time"

	"embra/internal/collector/execmon"
	"embra/internal/event"
	"embra/internal/novelty"
)

type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time      { return c.now }
func (c *testClock) Add(d time.Duration) { c.now = c.now.Add(d) }

func rawSockEvent(fp, outcome string) *event.Event {
	return &event.Event{
		Type: event.TypeRawSock, Severity: "low",
		Fields: map[string]string{
			"fp": fp, "score_qualifier": "sock_raw", "outcome": outcome,
		},
	}
}

func TestPrepareStartsFPAgeAndAnnotatesShadowWithoutMutatingSeverity(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := novelty.New(novelty.Config{Now: clock.Now})
	engine := New(store)
	fp := "1:2:3@4"
	gen := execmon.Generation{PID: 10, StartTime: 100, Fingerprint: fp}
	engine.Prepare(&event.Event{Type: event.TypeProcessExec}, gen)
	clock.Add(25 * time.Hour)

	ev := rawSockEvent(fp, novelty.OutcomeSuccess)
	engine.Prepare(ev, gen)
	if ev.Severity != "low" {
		t.Fatalf("shadow canonical severity'yi değiştirdi: %q", ev.Severity)
	}
	if ev.Fields["base_severity"] != "low" || ev.Fields["novelty"] != "novel" ||
		ev.Fields["novelty_delta"] != "1" || ev.Fields["shadow_severity"] != "medium" ||
		ev.Fields["legacy_severity"] != "low" || ev.Fields["score_mode"] != "shadow" {
		t.Fatalf("shadow breakdown yanlış: %+v", ev.Fields)
	}
	if ev.Fields["candidate_key"] == "" || store.Pending() != 1 {
		t.Fatalf("success event öğrenme adayı olmadı: %+v pending=%d", ev.Fields, store.Pending())
	}
}

func TestPrepareActiveAppliesShadowAndFallbackPreservesLegacy(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := novelty.New(novelty.Config{Now: clock.Now})
	mode := NewModeController(ModeConfig{
		Requested: ModeActive, HealthWindow: time.Second, Now: clock.Now,
	})
	snapshot := healthySnapshot()
	mode.Observe(snapshot)
	clock.Add(time.Second)
	mode.Observe(snapshot)
	if !mode.Active() {
		t.Fatalf("active test gate açılamadı: %+v", mode.Status())
	}
	engine := New(store, mode)
	fp := "11:12:13@14"
	store.RecordFingerprint(fp)
	clock.Add(25 * time.Hour)
	gen := execmon.Generation{PID: 41, StartTime: 410, Fingerprint: fp}

	active := rawSockEvent(fp, novelty.OutcomeSuccess)
	engine.Prepare(active, gen)
	if active.Severity != "medium" || active.Fields["legacy_severity"] != "low" ||
		active.Fields["shadow_severity"] != "medium" || active.Fields["score_mode"] != "active" {
		t.Fatalf("active shadow severity'yi uygulamadı: %+v", active)
	}

	snapshot.RingbufDrops = 1
	mode.Observe(snapshot)
	fallback := rawSockEvent(fp, novelty.OutcomeSuccess)
	engine.Prepare(fallback, execmon.Generation{PID: 42, StartTime: 420, Fingerprint: fp})
	if fallback.Severity != "low" || fallback.Fields["shadow_severity"] != "medium" ||
		fallback.Fields["score_mode"] != "shadow" || fallback.Fields["score_state"] != "fallback" {
		t.Fatalf("fallback canonical severity'yi korumadı: %+v", fallback)
	}
}

func TestPrepareLearningFailedStickyAndLearnedStates(t *testing.T) {
	clock := &testClock{now: time.Unix(1_800_000_000, 0)}
	store := novelty.New(novelty.Config{Now: clock.Now})
	engine := New(store)
	fp := "5:6:7@8"
	gen := execmon.Generation{PID: 20, StartTime: 200, Fingerprint: fp}

	learning := rawSockEvent(fp, novelty.OutcomeSuccess)
	engine.Prepare(learning, gen)
	if learning.Fields["novelty"] != "learning" || learning.Fields["novelty_delta"] != "0" {
		t.Fatalf("learning severity değiştirdi: %+v", learning.Fields)
	}

	failed := rawSockEvent(fp, "failed")
	engine.Prepare(failed, execmon.Generation{PID: 21, StartTime: 201, Fingerprint: fp})
	if failed.Fields["base_severity"] != "low" || failed.Fields["shadow_severity"] != "low" ||
		failed.Fields["novelty_delta"] != "0" || failed.Fields["candidate_key"] != "" {
		t.Fatalf("failed outcome sabit low değil: %+v", failed.Fields)
	}

	sticky := &event.Event{Type: event.TypePtrace, Severity: "critical", Fields: map[string]string{
		"fp": fp, "score_qualifier": "write", "outcome": novelty.OutcomeSuccess,
	}}
	engine.Prepare(sticky, gen)
	if sticky.Fields["novelty"] != "novel" || sticky.Fields["candidate_key"] != "" {
		t.Fatalf("sticky sonuç onaysız/öğrenmesiz kalmadı: %+v", sticky.Fields)
	}

	clock.Add(35 * time.Second)
	store.CommitDue()
	clock.Add(time.Hour)
	second := rawSockEvent(fp, novelty.OutcomeSuccess)
	engine.Prepare(second, execmon.Generation{PID: 22, StartTime: 202, Fingerprint: fp})
	clock.Add(35 * time.Second)
	store.CommitDue()
	clock.Add(24 * time.Hour)
	learned := rawSockEvent(fp, novelty.OutcomeSuccess)
	engine.Prepare(learned, execmon.Generation{PID: 23, StartTime: 203, Fingerprint: fp})
	if learned.Fields["novelty"] != "normal" || learned.Fields["shadow_severity"] != "info" {
		t.Fatalf("learned normal delta uygulanmadı: %+v", learned.Fields)
	}
}

func TestPreparePreservesUnscoredAndHandlesUnknownFingerprint(t *testing.T) {
	store := novelty.New(novelty.Config{})
	engine := New(store)
	preserved := &event.Event{Type: event.TypeMassDelete, Severity: "high", Fields: map[string]string{"ops": "100"}}
	engine.Prepare(preserved, execmon.Generation{})
	if preserved.Severity != "high" || preserved.Fields["novelty"] != "" {
		t.Fatalf("preserve event değişti: %+v", preserved)
	}

	unknown := rawSockEvent("unknown", novelty.OutcomeSuccess)
	engine.Prepare(unknown, execmon.Generation{PID: 30, StartTime: 300, Fingerprint: "unknown"})
	if unknown.Fields["novelty"] != "unknown" || unknown.Fields["shadow_severity"] != "low" ||
		unknown.Fields["candidate_key"] != "" {
		t.Fatalf("unknown fingerprint fail-safe değil: %+v", unknown.Fields)
	}
}

func TestVetoingPublisherVetoesBeforePublish(t *testing.T) {
	store := novelty.New(novelty.Config{})
	key := novelty.Key{Fingerprint: "9:9:9@9", Class: event.TypeRawSock, Qualifier: "sock_raw"}
	candidate := store.Observe(novelty.Observation{
		Key: key, Generation: "90:1", Outcome: novelty.OutcomeSuccess,
	})
	if candidate == "" || store.Pending() != 1 {
		t.Fatal("test adayı kurulmadı")
	}
	published := false
	publish := VetoingPublisher(store, func(*event.Event) {
		published = true
		if store.Pending() != 0 {
			t.Fatal("alert veto uygulanmadan yayınlandı")
		}
	})
	publish(&event.Event{Type: event.TypeAlert, Fields: map[string]string{
		"candidate_key": candidate, "veto_keys": candidate + ", " + candidate,
	}})
	if !published || store.Pending() != 0 {
		t.Fatalf("veto/publish başarısız: published=%v pending=%d", published, store.Pending())
	}
}
