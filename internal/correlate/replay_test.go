package correlate

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"embra/internal/event"
)

// TestReplayLive, EMBRA_REPLAY ile verilen canlı event dökümünü correlator'dan
// geçirir ve üretilen alarmları loglar — yanlış pozitif denetimi için elle
// çalıştırılır: EMBRA_REPLAY=/path/events.json go test -run ReplayLive -v
func TestReplayLive(t *testing.T) {
	path := os.Getenv("EMBRA_REPLAY")
	if path == "" {
		t.Skip("EMBRA_REPLAY verilmedi")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var events []*event.Event
	if err := json.Unmarshal(data, &events); err != nil {
		t.Fatal(err)
	}
	var alerts []*event.Event
	c := New(0, func(ev *event.Event) { alerts = append(alerts, ev) })
	// Timeline en-yeni-önce döner; kronolojik sıraya çevir. Event'lerin
	// kendi zaman damgası kullanılır ki pencereler gerçekçi işlesin.
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		c.now = func() time.Time { return ev.Time }
		c.Handle(ev)
	}
	t.Logf("%d event → %d korelasyon alarmı", len(events), len(alerts))
	for _, a := range alerts {
		t.Logf("  [%s] %s (pid=%d, zincir=%q)", a.Severity, a.Message, a.PID, a.Fields["chain"])
	}
}
