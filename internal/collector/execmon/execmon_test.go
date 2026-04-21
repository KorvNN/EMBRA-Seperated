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

func TestExitReason(t *testing.T) {
	cases := []struct {
		code uint32
		want string
	}{
		{0, ""},               // temiz çıkış — ek yok
		{1 << 8, " (kod 1)"},  // exit(1)
		{9, " (sinyal 9)"},    // SIGKILL
		{0x8b, " (sinyal 11)"}, // SIGSEGV + core dump biti
	}
	for _, c := range cases {
		if got := exitReason(c.code); got != c.want {
			t.Errorf("exitReason(%#x) = %q, beklenen %q", c.code, got, c.want)
		}
	}
}

func TestClassifyOpen(t *testing.T) {
	cases := []struct {
		path  string
		flags uint32
		sev   string
		ok    bool
	}{
		{"/etc/shadow", oRdonly, "critical", true},           // gizli veri okuması bile kritik
		{"/etc/passwd", oRdonly, "", false},                  // NSS okuması gürültü
		{"/etc/passwd", oWronly, "high", true},               // ama yazma önemli
		{"/etc/sudoers", oRdonly, "high", true},              // her sudo'da görünür
		{"/etc/sudoers.d/evil", oWronly | oCreat, "critical", true},
		{"/home/kroven/.ssh/id_rsa", oRdonly, "high", true},  // anahtar hırsızlığı
		{"/home/kroven/.ssh/authorized_keys", oWronly, "critical", true},
		{"/etc/ld.so.cache", oRdonly, "", false},             // liste dışı okuma
		{"/etc/hosts", oWronly | oTrunc, "medium", true},     // liste dışı ama /etc yazması
		{"/etc/cron.d/job", oRdonly, "medium", true},
	}
	for _, c := range cases {
		sev, ok := classifyOpen(c.path, c.flags)
		if sev != c.sev || ok != c.ok {
			t.Errorf("classifyOpen(%q, %#o) = (%q, %v), beklenen (%q, %v)",
				c.path, c.flags, sev, ok, c.sev, c.ok)
		}
	}
}

func TestToEventOpen(t *testing.T) {
	pe := sample(kindOpen, "cat", "/etc/shadow")
	pe.Aux = oRdonly
	ev := toEvent(pe, "kroven")
	if ev == nil {
		t.Fatal("izleme listesindeki open için event üretilmedi")
	}
	if ev.Type != event.TypeFileOpen || ev.Severity != "critical" {
		t.Errorf("tip/severity yanlış: %s/%s", ev.Type, ev.Severity)
	}
	if ev.Fields["path"] != "/etc/shadow" || ev.Fields["access"] != "okuma" {
		t.Errorf("alanlar yanlış: %+v", ev.Fields)
	}
}

func TestToEventOpenFiltered(t *testing.T) {
	pe := sample(kindOpen, "ls", "/etc/ld.so.cache")
	pe.Aux = oRdonly
	if ev := toEvent(pe, "kroven"); ev != nil {
		t.Errorf("liste dışı open için event üretilmemeliydi: %+v", ev)
	}
}

func TestPtraceEvent(t *testing.T) {
	pe := sample(kindPtrace, "gdb", "")
	pe.Aux, pe.Aux2 = 16, 4321 // ATTACH
	ev := toEvent(pe, "kroven")
	if ev == nil || ev.Type != event.TypePtrace || ev.Severity != "high" {
		t.Fatalf("ptrace ATTACH yanlış: %+v", ev)
	}
	if ev.Fields["request"] != "ATTACH" || ev.Fields["target_pid"] != "4321" {
		t.Errorf("alanlar yanlış: %+v", ev.Fields)
	}

	pe.Aux = 5 // POKEDATA — bellek yazma, injection şüphesi
	if ev := toEvent(pe, "kroven"); ev.Severity != "critical" {
		t.Errorf("POKEDATA critical olmalı: %s", ev.Severity)
	}
}

func TestSetidEvent(t *testing.T) {
	pe := sample(kindSetID, "exploit", "")
	pe.UID, pe.Aux, pe.Aux2 = 1000, 0, 0 // kullanıcı → root
	ev := toEvent(pe, "kroven")
	if ev == nil || ev.Severity != "critical" {
		t.Fatalf("kullanıcı→root critical olmalı: %+v", ev)
	}

	pe.UID, pe.Aux = 0, 33 // root → www-data (yetki bırakma)
	if ev := toEvent(pe, "root"); ev.Severity != "info" {
		t.Errorf("yetki bırakma info olmalı: %s", ev.Severity)
	}

	pe.Aux = ^uint32(0) // -1 = değişiklik yok
	if ev := toEvent(pe, "root"); ev != nil {
		t.Errorf("-1 hedefli setid event üretmemeliydi: %+v", ev)
	}
}

func TestMemfdEvent(t *testing.T) {
	pe := sample(kindMemfd, "payload", "evil_stage2")
	ev := toEvent(pe, "kroven")
	if ev == nil || ev.Type != event.TypeMemfd {
		t.Fatalf("memfd event üretilmedi: %+v", ev)
	}
	if ev.Fields["name"] != "evil_stage2" {
		t.Errorf("memfd adı yanlış: %+v", ev.Fields)
	}
}
