package detect

import (
	"testing"

	"embra/internal/event"
)

// Sigma tags → ATT&CK tekniği türetme ve alarma taşınması.
func TestTechniqueFromSigmaTags(t *testing.T) {
	cases := map[string]struct {
		tags []string
		want string
	}{
		"alt-teknik": {[]string{"attack.privilege_escalation", "attack.t1055.008"}, "T1055.008"},
		"ana teknik": {[]string{"attack.t1548"}, "T1548"},
		"büyük harf": {[]string{"ATTACK.T1070"}, "T1070"},
		"teknik yok": {[]string{"attack.defense_evasion"}, ""},
		"boş":        {nil, ""},
	}
	for name, tc := range cases {
		if got := techniqueFromTags(tc.tags); got != tc.want {
			t.Errorf("%s: %q bekleniyordu, %q geldi", name, tc.want, got)
		}
	}
}

// Etiketli bir kural eşleşince alarm technique alanını taşımalı.
func TestFindingCarriesTechnique(t *testing.T) {
	rules, filters, err := ParseRules([]byte(`
title: Test ptrace
id: test-ptrace
level: high
tags:
  - attack.t1055.008
detection:
  sel:
    embra.type: ptrace
  condition: sel
`))
	if err != nil {
		t.Fatalf("kural yüklenemedi: %v", err)
	}
	eng := NewEngine(rules, filters)
	ev := event.New(event.SourceEmbra, event.TypePtrace)
	fs := eng.Eval(ev)
	if len(fs) != 1 {
		t.Fatalf("1 eşleşme bekleniyordu, %d geldi", len(fs))
	}
	if fs[0].Technique != "T1055.008" {
		t.Fatalf("technique T1055.008 bekleniyordu, %q geldi", fs[0].Technique)
	}
}
