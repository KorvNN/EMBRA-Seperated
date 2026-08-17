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
	rules         []*Rule
	filters       []*Filter
	filtersByRule map[string][]*Filter
}

// NewEngine, verilen kurallar ve global filtrelerle bir motor oluşturur.
func NewEngine(rules []*Rule, filters []*Filter) *Engine {
	e := &Engine{rules: rules, filters: filters, filtersByRule: make(map[string][]*Filter)}
	for _, f := range filters {
		for _, ruleID := range f.Filter.Rules {
			e.filtersByRule[ruleID] = append(e.filtersByRule[ruleID], f)
		}
	}
	return e
}

// Len, yüklü kural sayısını verir (loglama/teşhis için).
func (e *Engine) Len() int { return len(e.rules) }

// Filters, yüklü global filtre sayısını verir (loglama/teşhis için).
func (e *Engine) Filters() int { return len(e.filters) }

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
		if !r.matches(fields) {
			continue
		}
		keep := true
		for _, f := range e.filtersByRule[r.ID] {
			if f.Logsource.Category != "" && f.Logsource.Category != cat {
				continue
			}
			if !f.matches(fields) {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, Finding{RuleID: r.ID, Title: r.Title, Level: r.Level, Technique: techniqueFromTags(r.Tags)})
		}
	}
	return out
}
