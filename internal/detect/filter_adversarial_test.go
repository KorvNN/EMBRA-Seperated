package detect

import (
	"testing"

	"embra/internal/event"
)

// Bu dosya, global filtre desteğinin sınır durumlarını kurcalar: boş/yorum
// dokümanlar, pozitif condition'lı filtre, nil Fields'lı event ve aynı kuralı
// hedefleyen birden çok filtre.

// Boş ve yalnız-yorum YAML dokümanları eskisi gibi sessizce atlanmalı —
// ParseRules'un yeni node-tabanlı yolu bunları kural sanıp "detection yok"
// hatasına düşürmemeli.
func TestParseRulesSkipsEmptyAndCommentOnlyDocuments(t *testing.T) {
	yml := "---\n---\n# sadece yorum\n---\n" + mkfifoTestRule + "\n---\n"
	rules, filters, err := ParseRules([]byte(yml))
	if err != nil {
		t.Fatalf("boş dokümanlar hataya düşürdü: %v", err)
	}
	if len(rules) != 1 || len(filters) != 0 {
		t.Fatalf("1 kural + 0 filtre bekleniyordu: %d, %d", len(rules), len(filters))
	}
}

// Pozitif condition'lı filtre (not'suz): condition false dönen her eşleşme
// bastırılır — yani filtre "yalnız şunu tut" olarak da çalışır.
func TestGlobalFilterPositiveConditionKeepsOnlyMatching(t *testing.T) {
	filter := `
title: yalniz tmp tut
id: filter-pos
filter:
  rules: [mkfifo-rule]
  keep:
    CommandLine|contains: '/tmp/'
  condition: keep
`
	rules, filters, err := ParseRules([]byte(mkfifoTestRule + "\n---\n" + filter))
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(rules, filters)

	inTmp := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo", Message: "mkfifo /tmp/a.fifo"}
	if len(eng.Eval(inTmp)) != 1 {
		t.Fatal("condition'a uyan eşleşme tutulmalıydı")
	}
	elsewhere := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo", Message: "mkfifo /home/x/a.fifo"}
	if got := eng.Eval(elsewhere); len(got) != 0 {
		t.Fatalf("condition'a uymayan eşleşme bastırılmalıydı: %+v", got)
	}
}

// Fields'ı nil olan event filtre değerlendirmesinde panic'lememeli; CommandLine
// alanı yoksa "not selection" true kalır ve alarm geçer.
func TestGlobalFilterNilFieldsEvent(t *testing.T) {
	rules, filters, err := ParseRules([]byte(mkfifoTestRule + "\n---\n" + p10kTestFilter))
	if err != nil {
		t.Fatal(err)
	}
	ev := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo"}
	if got := NewEngine(rules, filters).Eval(ev); len(got) != 1 {
		t.Fatalf("CommandLine'sız event bastırılmamalıydı: %+v", got)
	}
}

// Aynı kuralı hedefleyen iki filtreden HERHANGİ biri bastırırsa alarm düşer
// (AND semantiği: tüm filtrelerin condition'ı geçmeli).
func TestMultipleFiltersOnSameRuleAllMustPass(t *testing.T) {
	second := `
title: ikinci filtre
id: filter-2
filter:
  rules: [mkfifo-rule]
  selection:
    CommandLine|contains: '/run/user/'
  condition: not selection
`
	rules, filters, err := ParseRules([]byte(mkfifoTestRule + "\n---\n" + p10kTestFilter + "\n---\n" + second))
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(rules, filters)
	if eng.Filters() != 2 {
		t.Fatalf("2 filtre bekleniyordu: %d", eng.Filters())
	}
	byFirst := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo", Message: "mkfifo /tmp/p10k.worker.1.fifo"}
	bySecond := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo", Message: "mkfifo /run/user/1000/a.fifo"}
	neither := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo", Message: "mkfifo /dev/shm/a.fifo"}
	if len(eng.Eval(byFirst)) != 0 || len(eng.Eval(bySecond)) != 0 {
		t.Fatal("iki filtreden biri bastırmalıydı")
	}
	if len(eng.Eval(neither)) != 1 {
		t.Fatal("hiçbir filtreye takılmayan eşleşme geçmeliydi")
	}
}

// Dağıtılan p10k filtresi gerçek upstream mkfifo kurallarına karşı uçtan uca:
// gerçek kural + gerçek filtre + gerçek exec alanları.
func TestShippedP10kFilterEndToEnd(t *testing.T) {
	rules, filters, err := LoadDir("../../configs/sigma")
	if err != nil {
		t.Fatalf("ruleset yüklenemedi: %v", err)
	}
	eng := NewEngine(rules, filters)

	p10k := &event.Event{
		Type:   event.TypeProcessExec,
		Binary: "/usr/bin/mkfifo",
		// p10k gerçek çağrısı: mkfifo -o600 benzeri argümanlarla worker fifo'su
		Message: "mkfifo /tmp/p10k.worker.12345.fifo",
		Fields:  map[string]string{"parent_binary": "/usr/bin/zsh"},
	}
	for _, f := range eng.Eval(p10k) {
		if f.RuleID == "999c3b12-0a8c-40b6-8e13-dd7d62b75c7a" || f.RuleID == "9d779ce8-5256-4b13-8b6f-b91c602b43f4" {
			t.Fatalf("p10k fifo'su mkfifo kuralına takıldı: %+v", f)
		}
	}

	evil := &event.Event{Type: event.TypeProcessExec, Binary: "/usr/bin/mkfifo", Message: "mkfifo /tmp/backdoor.fifo"}
	found := false
	for _, f := range eng.Eval(evil) {
		if f.RuleID == "999c3b12-0a8c-40b6-8e13-dd7d62b75c7a" {
			found = true
		}
	}
	if !found {
		t.Fatal("gerçek şüpheli fifo hâlâ yakalanmalıydı — filtre fazla geniş olabilir")
	}
}

func TestShippedLegitimateTmpShellFilterEndToEnd(t *testing.T) {
	rules, filters, err := LoadDir("../../configs/sigma")
	if err != nil {
		t.Fatalf("ruleset yüklenemedi: %v", err)
	}
	eng := NewEngine(rules, filters)
	const targetRule = "30bcce26-51c5-49f2-99c8-7b59e3af36c7"
	hasTarget := func(ev *event.Event) bool {
		for _, finding := range eng.Eval(ev) {
			if finding.RuleID == targetRule {
				return true
			}
		}
		return false
	}

	codexCommand := `/usr/bin/zsh -c __CODEX_SNAPSHOT_OVERRIDE_SET_0="${CODEX_PERMISSION_PROFILE+x}"; ` +
		`__CODEX_SNAPSHOT_PROXY_OVERRIDE_SET_0="${ALL_PROXY+x}"; GOCACHE=/tmp/embra-go-cache go test ./...`
	for _, parent := range []string{"/usr/bin/bwrap", "/opt/codex/bin/codex"} {
		codex := &event.Event{
			Type: event.TypeProcessExec, Binary: "/usr/bin/zsh", Message: codexCommand,
			Fields: map[string]string{"parent_binary": parent},
		}
		if hasTarget(codex) {
			t.Fatalf("Codex sandbox wrapper FP'si filtrelenmedi (parent=%s)", parent)
		}
	}

	pacman := &event.Event{
		Type: event.TypeProcessExec, Binary: "/usr/bin/bash",
		Message: "/usr/bin/bash -c . /tmp/alpm_0wjX8u/.INSTALL; post_install 4.7.2-1",
		Fields:  map[string]string{"parent_binary": "/usr/bin/pacman"},
	}
	if hasTarget(pacman) {
		t.Fatal("pacman .INSTALL FP'si filtrelenmedi")
	}

	attacks := []*event.Event{
		{Type: event.TypeProcessExec, Binary: "/usr/bin/zsh", Message: "/usr/bin/zsh -c /tmp/payload.sh", Fields: map[string]string{"parent_binary": "/usr/bin/bwrap"}},
		{Type: event.TypeProcessExec, Binary: "/usr/bin/bash", Message: "/usr/bin/bash -c /tmp/alpm_evil/payload.sh", Fields: map[string]string{"parent_binary": "/usr/bin/pacman"}},
		{Type: event.TypeProcessExec, Binary: "/usr/bin/bash", Message: "/usr/bin/bash -c . /tmp/alpm_evil/.INSTALL; id", Fields: map[string]string{"parent_binary": "/usr/bin/python3"}},
	}
	for i, attack := range attacks {
		if !hasTarget(attack) {
			t.Fatalf("dar filtre gerçek /tmp shell eşleşmesini kaçırdı (case=%d): %+v", i, attack)
		}
	}
}
