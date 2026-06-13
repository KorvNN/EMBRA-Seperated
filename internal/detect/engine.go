package detect

import (
	"strings"

	"embra/internal/event"
)

// Finding, bir kuralın bir event ile eşleşmesi.
type Finding struct {
	RuleID    string
	Title     string
	Level     string // Sigma seviyesi (info/low/medium/high/critical)
	Technique string // ATT&CK tekniği (ör. "T1055.008"); tags yoksa ""
}

// techniqueFromTags, Sigma etiketleri arasından ilk "attack.tXXXX[.YYY]"
// değerini bulup "T1055.008" biçiminde döndürür (yoksa "").
func techniqueFromTags(tags []string) string {
	for _, t := range tags {
		s := strings.TrimPrefix(strings.ToLower(t), "attack.")
		if len(s) >= 2 && s[0] == 't' && s[1] >= '0' && s[1] <= '9' {
			return strings.ToUpper(s)
		}
	}
	return ""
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
			out = append(out, Finding{RuleID: r.ID, Title: r.Title, Level: r.Level, Technique: techniqueFromTags(r.Tags)})
		}
	}
	return out
}
