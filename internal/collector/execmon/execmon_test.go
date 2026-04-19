package execmon

import (
	"testing"

	"embra/internal/event"
)

func sample(kind uint32, comm, filename string) *procEvent {
	pe := &procEvent{PID: 1234, PPID: 1000, UID: 1000, Kind: kind}
	copy(pe.Comm[:], comm)
	copy(pe.Filename[:], filename)
	return pe
}

func TestToEventExec(t *testing.T) {
	ev := toEvent(sample(kindExec, "curl", "/usr/bin/curl"), "kroven")
	if ev.Type != event.TypeProcessExec || ev.Source != event.SourceEmbra {
		t.Errorf("tip/kaynak yanlış: %s/%s", ev.Type, ev.Source)
	}
	if ev.PID != 1234 || ev.PPID != 1000 {
		t.Errorf("PID/PPID yanlış: %d/%d", ev.PID, ev.PPID)
	}
	if ev.Binary != "/usr/bin/curl" || ev.Comm != "curl" {
		t.Errorf("binary/comm yanlış: %q/%q", ev.Binary, ev.Comm)
	}
	if ev.User != "kroven" || ev.Fields["uid"] != "1000" {
		t.Errorf("kullanıcı bilgisi yanlış: %q %+v", ev.User, ev.Fields)
	}
}

func TestCStringCutsAtFirstNul(t *testing.T) {
	// Ring buffer'dan gelen buffer'da NUL'dan sonra çöp olabilir.
	pe := sample(kindExec, "head", "/usr/bin/head")
	copy(pe.Filename[len("/usr/bin/head")+1:], "mandbGARBAGE")
	ev := toEvent(pe, "kroven")
	if ev.Binary != "/usr/bin/head" {
		t.Errorf("çöp baytlar kesilmedi: %q", ev.Binary)
	}
}

func TestToEventExit(t *testing.T) {
	ev := toEvent(sample(kindExit, "curl", ""), "kroven")
	if ev.Type != event.TypeProcessExit {
		t.Errorf("tip yanlış: %s", ev.Type)
	}
	if ev.Binary != "" {
		t.Errorf("exit'te binary boş olmalı: %q", ev.Binary)
	}
	if ev.Message == "" {
		t.Error("exit mesajı boş")
	}
}
