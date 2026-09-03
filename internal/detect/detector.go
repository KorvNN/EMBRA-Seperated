package detect

import "embra/internal/event"

// Detector, bus'tan gelen event'leri Sigma motoruna sokar ve eşleşmeleri
// alarm event'i olarak geri yayınlar. Kendi ürettiği alarmları (TypeAlert)
// yeniden değerlendirmez — sonsuz döngü olmaz.
type Detector struct {
	engine  *Engine
	publish func(*event.Event)
}

// NewDetector, motoru ve alarm yayıncısını bağlayan bir Detector döndürür.
func NewDetector(engine *Engine, publish func(*event.Event)) *Detector {
	return &Detector{engine: engine, publish: publish}
}

// Run, verilen abone kanalını kapanana dek okur. main.go'da bir goroutine'de
// çağrılır: go det.Run(bus.Subscribe(1024)).
func (d *Detector) Run(events <-chan *event.Event) {
	for ev := range events {
		if ev.Type == event.TypeAlert {
			continue // kendi çıktımız
		}
		for _, f := range d.engine.Eval(ev) {
			d.publish(d.alert(ev, f))
		}
	}
}

// alert, bir Finding'i timeline'a basılacak event'e çevirir; tetikleyen
// event'in süreç kimliğini taşır ki UI aynı sürece iliştirebilsin.
func (d *Detector) alert(src *event.Event, f Finding) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeAlert)
	ev.PID = src.PID
	ev.PPID = src.PPID
	ev.Comm = src.Comm
	ev.Binary = src.Binary
	ev.User = src.User
	ev.Severity = normalizeLevel(f.Level)
	ev.Message = f.Title
	ev.Fields = map[string]string{
		"rule_id":      f.RuleID,
		"sigma_level":  f.Level,
		"matched_type": src.Type,
	}
	if src.Type == event.TypeProcessExec && src.Message != "" {
		ev.Fields["command"] = src.Message
	}
	if parent := src.Fields["parent_binary"]; parent != "" {
		ev.Fields["parent_binary"] = parent
	}
	if cmdline := src.Fields["parent_cmdline"]; cmdline != "" {
		ev.Fields["parent_cmdline"] = cmdline
	}
	// Sigma alarmı kaynağın gecikmeli-learning adayını aynen taşır. Main'deki
	// vetoing publisher bunu bus'a yayınlamadan önce senkron veto eder.
	if candidate := src.Fields["candidate_key"]; candidate != "" {
		ev.Fields["candidate_key"] = candidate
		ev.Fields["veto_keys"] = candidate
	}
	// ATT&CK tekniği: önce kuralın etiketinden, yoksa tetikleyen event'ten.
	if tech := f.Technique; tech != "" {
		ev.Fields["technique"] = tech
	} else if tech := src.Fields["technique"]; tech != "" {
		ev.Fields["technique"] = tech
	}
	return ev
}

// normalizeLevel, Sigma seviyesini bizim severity sözlüğümüze çevirir.
func normalizeLevel(level string) string {
	switch level {
	case "informational":
		return "info"
	case "low", "medium", "high", "critical":
		return level
	default:
		return "medium"
	}
}
