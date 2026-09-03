package detect

import (
	"testing"

	"embra/internal/event"
)

func TestAlertCarriesExecAndParentDetails(t *testing.T) {
	src := &event.Event{
		Type:    event.TypeProcessExec,
		Message: "/usr/bin/mkfifo /tmp/p10k.worker.42.fifo",
		Fields: map[string]string{
			"parent_binary":  "/usr/bin/zsh",
			"parent_cmdline": "zsh -l",
			"candidate_key":  "candidate-1",
		},
	}
	got := (&Detector{}).alert(src, Finding{RuleID: "rule-1", Level: "medium"})
	if got.Fields["command"] != src.Message {
		t.Errorf("tam exec komutu taşınmadı: %q", got.Fields["command"])
	}
	if got.Fields["parent_binary"] != "/usr/bin/zsh" {
		t.Errorf("parent_binary taşınmadı: %q", got.Fields["parent_binary"])
	}
	if got.Fields["parent_cmdline"] != "zsh -l" {
		t.Errorf("parent_cmdline taşınmadı: %q", got.Fields["parent_cmdline"])
	}
	if got.Fields["candidate_key"] != "candidate-1" || got.Fields["veto_keys"] != "candidate-1" {
		t.Errorf("Sigma candidate/veto anahtarını taşımadı: %+v", got.Fields)
	}
}

func TestAlertDoesNotAddCommandForNonExecEvent(t *testing.T) {
	src := &event.Event{
		Type:    event.TypeFileOpen,
		Message: "/etc/shadow",
		Fields:  map[string]string{"parent_binary": "/usr/bin/cat"},
	}
	got := (&Detector{}).alert(src, Finding{RuleID: "rule-2", Level: "high"})
	if _, ok := got.Fields["command"]; ok {
		t.Fatalf("exec olmayan alarm command taşımamalı: %+v", got.Fields)
	}
	if got.Fields["parent_binary"] != "/usr/bin/cat" {
		t.Errorf("parent bilgisi event tipinden bağımsız taşınmalı: %+v", got.Fields)
	}
}
