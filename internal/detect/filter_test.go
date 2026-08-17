package detect

import (
	"strings"
	"testing"

	"embra/internal/event"
)

const mkfifoTestRule = `
title: Mkfifo testi
id: mkfifo-rule
level: medium
logsource: {category: process_creation}
detection:
  selection:
    Image|endswith: '/mkfifo'
  condition: selection
`

const p10kTestFilter = `
title: p10k filtresi
id: filter-1
description: test filtresi
logsource: {category: process_creation}
filter:
  rules:
    - mkfifo-rule
  selection:
    CommandLine|contains: '/tmp/p10k.worker.'
  condition: not selection
`

func TestParseRulesRecognizesFilterDocument(t *testing.T) {
	rules, filters, err := ParseRules([]byte(p10kTestFilter))
	if err != nil {
		t.Fatalf("filtre derlenemedi: %v", err)
	}
	if len(rules) != 0 {
		t.Fatalf("filter belgesi kural listesine girdi: %d", len(rules))
	}
	if len(filters) != 1 || filters[0].ID != "filter-1" {
		t.Fatalf("1 filtre bekleniyordu: %+v", filters)
	}
}

func TestParseRulesRejectsInvalidFilters(t *testing.T) {
	tests := []struct {
		name, body string
	}{
		{"rules yok", "condition: selection\n  selection:\n    CommandLine: x"},
		{"rules boş", "rules: []\n  condition: selection\n  selection:\n    CommandLine: x"},
		{"condition yok", "rules: [mkfifo-rule]\n  selection:\n    CommandLine: x"},
		{"bilinmeyen modifier", "rules: [mkfifo-rule]\n  selection:\n    CommandLine|cidr: 10.0.0.0/8\n  condition: selection"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			yml := "title: bozuk filtre\nfilter:\n  " + tt.body + "\n"
			if _, _, err := ParseRules([]byte(yml)); err == nil {
				t.Fatal("geçersiz filtre reddedilmeliydi")
			}
		})
	}
}

func TestParseRulesMixedDocuments(t *testing.T) {
	yml := mkfifoTestRule + "\n---\n" + p10kTestFilter
	rules, filters, err := ParseRules([]byte(yml))
	if err != nil {
		t.Fatalf("karışık akış derlenemedi: %v", err)
	}
	if len(rules) != 1 || len(filters) != 1 {
		t.Fatalf("1 kural + 1 filtre bekleniyordu: %d, %d", len(rules), len(filters))
	}
}

func TestGlobalFilterEvalSemantics(t *testing.T) {
	rules, filters, err := ParseRules([]byte(mkfifoTestRule + "\n---\n" + p10kTestFilter))
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(rules, filters)
	if eng.Len() != 1 || eng.Filters() != 1 {
		t.Fatalf("motor sayıları yanlış: %d kural, %d filtre", eng.Len(), eng.Filters())
	}

	p10k := &event.Event{
		Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo",
		Message: "/usr/bin/mkfifo /tmp/p10k.worker.123.fifo",
	}
	if findings := eng.Eval(p10k); len(findings) != 0 {
		t.Fatalf("p10k komutu bastırılmalıydı: %+v", findings)
	}

	other := &event.Event{
		Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo",
		Message: "/usr/bin/mkfifo /tmp/suspicious.fifo",
	}
	if findings := eng.Eval(other); len(findings) != 1 {
		t.Fatalf("farklı komut bastırılmamalıydı: %+v", findings)
	}
}

func TestGlobalFilterDoesNotAffectUnlistedRule(t *testing.T) {
	otherRule := strings.Replace(mkfifoTestRule, "id: mkfifo-rule", "id: other-rule", 1)
	rules, filters, err := ParseRules([]byte(otherRule + "\n---\n" + p10kTestFilter))
	if err != nil {
		t.Fatal(err)
	}
	ev := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo", Message: "mkfifo /tmp/p10k.worker.1.fifo"}
	if findings := NewEngine(rules, filters).Eval(ev); len(findings) != 1 {
		t.Fatalf("listelenmeyen kural etkilenmemeliydi: %+v", findings)
	}
}

func TestGlobalFilterCategoryMismatchIsIgnored(t *testing.T) {
	filter := strings.Replace(p10kTestFilter, "category: process_creation", "category: network_connection", 1)
	rules, filters, err := ParseRules([]byte(mkfifoTestRule + "\n---\n" + filter))
	if err != nil {
		t.Fatal(err)
	}
	ev := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo", Message: "mkfifo /tmp/p10k.worker.1.fifo"}
	if findings := NewEngine(rules, filters).Eval(ev); len(findings) != 1 {
		t.Fatalf("kategori uyuşmayan filtre uygulanmamalıydı: %+v", findings)
	}
}
