package respond

import (
	"errors"
	"testing"

	"embra/internal/event"
)

// newTest, çağrıları kaydeden sahte suspend + yayınlanan alarmları toplayan
// bir Responder döndürür.
func newTest(suspendErr error) (*Responder, *[]int, *[]*event.Event) {
	var suspended []int
	var published []*event.Event
	r := New(
		func(pid int) error { suspended = append(suspended, pid); return suspendErr },
		func(ev *event.Event) { published = append(published, ev) },
	)
	r.SetEnabled(true)
	return r, &suspended, &published
}

func corrAlert(pid uint32, name string) *event.Event {
	e := event.New(event.SourceEmbra, event.TypeAlert)
	e.PID = pid
	e.Fields = map[string]string{"rule_source": "correlation", "correlation": name, "technique": "T1552"}
	return e
}

func TestMassDeleteDoesNotTriggerSuspend(t *testing.T) {
	r, suspended, published := newTest(nil)
	e := event.New(event.SourceEmbra, event.TypeMassDelete)
	e.PID = 4321
	r.handle(e)

	if len(*suspended) != 0 || len(*published) != 0 {
		t.Fatalf("ham mass_delete oto-tepki tetiklememeliydi: suspended=%v published=%d",
			*suspended, len(*published))
	}
}

func TestCorrelationTriggersSuspend(t *testing.T) {
	r, suspended, published := newTest(nil)
	r.handle(corrAlert(555, "cred_exfil"))
	if len(*suspended) != 1 || (*suspended)[0] != 555 {
		t.Fatalf("korelasyon alarmı süreci dondurmalıydı: %v", *suspended)
	}
	// Teknik sonuç alarmına taşınmalı.
	if (*published)[0].Fields["technique"] != "T1552" {
		t.Fatalf("teknik taşınmadı: %+v", (*published)[0].Fields)
	}
}

func TestCorrelationTriggerIgnoresInputSeverity(t *testing.T) {
	for _, severity := range []string{"info", "low", "medium", "high", "critical"} {
		r, suspended, published := newTest(nil)
		alert := corrAlert(556, "cred_exfil")
		alert.Severity = severity
		r.handle(alert)
		if len(*suspended) != 1 || len(*published) != 1 {
			t.Fatalf("severity=%q responder çıktısı değişti: suspended=%v published=%d",
				severity, *suspended, len(*published))
		}
	}
}

func TestSingleEventDoesNotTrigger(t *testing.T) {
	// Ham ptrace event'i (correlation değil) oto-tepki tetiklemez.
	r, suspended, _ := newTest(nil)
	e := event.New(event.SourceEmbra, event.TypePtrace)
	e.PID = 100
	e.Severity = "critical"
	r.handle(e)
	if len(*suspended) != 0 {
		t.Fatalf("tek-event oto-tepki tetiklememeliydi: %v", *suspended)
	}
}

func TestNonCorrelationAlertIgnored(t *testing.T) {
	// Sigma/baseline alarmı (rule_source != correlation) tetiklemez.
	r, suspended, _ := newTest(nil)
	e := event.New(event.SourceEmbra, event.TypeAlert)
	e.PID = 200
	e.Fields = map[string]string{"rule_source": "baseline"}
	r.handle(e)
	if len(*suspended) != 0 {
		t.Fatalf("baseline alarmı oto-tepki tetiklememeliydi: %v", *suspended)
	}
}

func TestDedupWithinWindow(t *testing.T) {
	r, suspended, _ := newTest(nil)
	r.handle(corrAlert(777, "revshell"))
	r.handle(corrAlert(777, "revshell")) // aynı pid, pencere içinde
	if len(*suspended) != 1 {
		t.Fatalf("aynı PID pencere içinde bir kez dondurulmalıydı: %v", *suspended)
	}
}

func TestSuspendFailureReported(t *testing.T) {
	r, _, published := newTest(errors.New("korumalı süreç"))
	r.handle(corrAlert(1, "data_destruction"))
	if len(*published) != 1 || (*published)[0].Fields["result"] != "başarısız" {
		t.Fatalf("başarısız tepki raporlanmalıydı: %+v", *published)
	}
}

func TestZeroPIDIgnored(t *testing.T) {
	r, suspended, published := newTest(nil)
	r.handle(corrAlert(0, "data_destruction"))
	if len(*suspended) != 0 || len(*published) != 0 {
		t.Fatalf("PID 0 için hiçbir şey yapılmamalıydı")
	}
}

func TestDisabledDoesNothing(t *testing.T) {
	// Kapalıyken tetikleyici bir sinyal bile hiçbir şey yapmamalı.
	r, suspended, published := newTest(nil)
	r.SetEnabled(false)
	r.handle(corrAlert(999, "data_destruction"))
	if len(*suspended) != 0 || len(*published) != 0 {
		t.Fatalf("kapalı responder tepki vermemeliydi: suspended=%v published=%d", *suspended, len(*published))
	}
	if r.Enabled() {
		t.Fatal("Enabled() false dönmeliydi")
	}
}
