package detect

import "embra/internal/event"

// Finding, bir kuralın bir event ile eşleşmesi.
type Finding struct {
	RuleID string
	Title  string
	Level  string // Sigma seviyesi (info/low/medium/high/critical)
}

// Engine, derlenmiş Sigma kurallarını tutar ve event'lere uygular.
type Engine struct {
	rules []*Rule
}

// NewEngine, verilen kurallarla bir motor oluşturur.
func NewEngine(rules []*Rule) *Engine {
	return &Engine{rules: rules}
}

// Rules, yüklü kural sayısını verir (loglama/teşhis için).
func (e *Engine) Len() int { return len(e.rules) }

// Eval, event'i tüm uygun kurallara karşı değerlendirir. Kural bir logsource
// kategorisi belirtmişse yalnız uyan event tiplerinde çalışır; belirtmemişse
// (yerel güvenlik event'leri) her zaman değerlendirilir.
func (e *Engine) Eval(ev *event.Event) []Finding {
	if len(e.rules) == 0 {
		return nil
	}
	cat := Category(ev.Type)
	fields := Fields(ev)
	var out []Finding
	for _, r := range e.rules {
		if r.Logsource.Category != "" && r.Logsource.Category != cat {
			continue
		}
		if r.matches(fields) {
			out = append(out, Finding{RuleID: r.ID, Title: r.Title, Level: r.Level})
		}
	}
	return out
}
