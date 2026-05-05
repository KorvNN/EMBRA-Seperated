package noise

import (
	"testing"
	"time"

	"embra/internal/event"
)

func collect(out *[]*event.Event) func(*event.Event) {
	return func(ev *event.Event) { *out = append(*out, ev) }
}

func execEv(pid, ppid uint32, binary string) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeProcessExec)
	ev.PID, ev.PPID, ev.Binary = pid, ppid, binary
	return ev
}

func exitEv(pid, ppid uint32, comm string) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeProcessExit)
	ev.PID, ev.PPID, ev.Comm = pid, ppid, comm
	return ev
}

func netEv(pid uint32, msg string) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeNetConnect)
	ev.PID, ev.Message = pid, msg
	return ev
}

func TestRepeatedSpawnSuppressed(t *testing.T) {
	var out []*event.Event
	s := New(time.Minute, collect(&out))

	// Aynı ebeveyn aynı binary'yi arka arkaya spawn ediyor (hp-manager →
	// nvidia-smi deseni): ilk exec+exit geçer, sonrakiler bastırılır.
	for pid := uint32(100); pid < 110; pid++ {
		s.Publish(execEv(pid, 2005, "/usr/bin/nvidia-smi"))
		s.Publish(exitEv(pid, 2005, "nvidia-smi"))
	}
	if len(out) != 2 {
		t.Fatalf("2 olay (ilk exec+exit) beklenirdi, %d geçti", len(out))
	}
	if out[0].Type != event.TypeProcessExec || out[1].Type != event.TypeProcessExit {
		t.Fatalf("beklenmeyen sıra: %s, %s", out[0].Type, out[1].Type)
	}
}

func TestDistinctBinariesPass(t *testing.T) {
	var out []*event.Event
	s := New(time.Minute, collect(&out))

	// Bir shell farklı komutlar çalıştırıyor: hepsi ayrı anahtar, hepsi geçer.
	s.Publish(execEv(200, 50, "/usr/bin/git"))
	s.Publish(execEv(201, 50, "/usr/bin/grep"))
	s.Publish(execEv(202, 50, "/usr/bin/ls"))
	if len(out) != 3 {
		t.Fatalf("farklı binary'ler bastırılmamalıydı: %d geçti", len(out))
	}
}

func TestRepeatedConnectSuppressedAndCounted(t *testing.T) {
	var out []*event.Event
	s := New(10*time.Millisecond, collect(&out))

	for i := 0; i < 5; i++ {
		s.Publish(netEv(458, "systemd-resolve → 192.168.1.1:53"))
	}
	if len(out) != 1 {
		t.Fatalf("pencere içinde tek connect geçmeliydi: %d", len(out))
	}
	// Pencere kapandıktan sonra gelen olay geçer ve bastırılan sayıyı taşır.
	time.Sleep(15 * time.Millisecond)
	s.Publish(netEv(458, "systemd-resolve → 192.168.1.1:53"))
	if len(out) != 2 {
		t.Fatalf("pencere sonrası olay geçmeliydi: %d", len(out))
	}
	if got := out[1].Fields["suppressed"]; got != "4" {
		t.Fatalf("bastırılan sayı 4 olmalıydı, %q alındı", got)
	}
}

func TestAlertsNeverSuppressed(t *testing.T) {
	var out []*event.Event
	s := New(time.Minute, collect(&out))

	for i := 0; i < 3; i++ {
		ev := event.New(event.SourceEmbra, event.TypeAlert)
		ev.PID, ev.Message = 7, "aynı alarm"
		s.Publish(ev)
	}
	if len(out) != 3 {
		t.Fatalf("alarmlar asla bastırılmamalı: %d geçti", len(out))
	}
}

func TestDisabledWindowPassesAll(t *testing.T) {
	var out []*event.Event
	s := New(0, collect(&out))
	for i := 0; i < 4; i++ {
		s.Publish(netEv(1, "aynı mesaj"))
	}
	if len(out) != 4 {
		t.Fatalf("pencere 0 iken filtre kapalı olmalı: %d geçti", len(out))
	}
}

func TestSurvivorExitPasses(t *testing.T) {
	var out []*event.Event
	s := New(time.Minute, collect(&out))

	// exec'i GEÇEN sürecin exit'i de geçmeli (timeline tutarlı kalır)…
	s.Publish(execEv(300, 60, "/usr/bin/curl"))
	s.Publish(exitEv(300, 60, "curl"))
	// …ama aynı ebeveynden ikinci curl'ün exec'i VE exit'i bastırılır.
	s.Publish(execEv(301, 60, "/usr/bin/curl"))
	s.Publish(exitEv(301, 60, "curl"))
	if len(out) != 2 {
		t.Fatalf("ilk exec+exit geçmeli, tekrar çifti bastırılmalıydı: %d", len(out))
	}
}
