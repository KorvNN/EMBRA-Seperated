package tetragon

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"embra/internal/event"
)

const sampleExec = `{"process_exec":{"process":{"exec_id":"a1","pid":4242,"uid":1000,"cwd":"/home/kroven","binary":"/usr/bin/curl","arguments":"https://example.com","docker":"abc123"},"parent":{"exec_id":"p1","pid":4200,"uid":1000,"binary":"/usr/bin/bash"}},"node_name":"host","time":"2026-07-02T17:00:00.000Z"}`

const sampleExit = `{"process_exit":{"process":{"pid":4242,"uid":1000,"binary":"/usr/bin/curl"},"parent":{"pid":4200,"binary":"/usr/bin/bash"},"signal":"SIGKILL","status":0},"time":"2026-07-02T17:00:01.000Z"}`

const sampleKprobe = `{"process_kprobe":{"process":{"pid":555,"uid":0,"binary":"/usr/bin/cat"},"parent":{"pid":500,"binary":"/usr/bin/bash"},"function_name":"security_file_permission","action":"KPROBE_ACTION_SIGKILL","policy_name":"deny-shadow-read"},"time":"2026-07-02T17:00:02.000Z"}`

func TestParseExec(t *testing.T) {
	ev, err := parseLine([]byte(sampleExec))
	if err != nil || ev == nil {
		t.Fatalf("parse başarısız: %v", err)
	}
	if ev.Source != event.SourceTetragon || ev.Type != event.TypeProcessExec {
		t.Errorf("kaynak/tip yanlış: %s/%s", ev.Source, ev.Type)
	}
	if ev.PID != 4242 || ev.PPID != 4200 {
		t.Errorf("PID/PPID yanlış: %d/%d", ev.PID, ev.PPID)
	}
	if ev.Binary != "/usr/bin/curl" || ev.Comm != "curl" {
		t.Errorf("binary/comm yanlış: %s/%s", ev.Binary, ev.Comm)
	}
	if ev.Container != "abc123" {
		t.Errorf("container yanlış: %s", ev.Container)
	}
	if ev.Fields["parent_binary"] != "/usr/bin/bash" || ev.Fields["uid"] != "1000" {
		t.Errorf("fields eksik: %+v", ev.Fields)
	}
	if ev.Time.UTC().Hour() != 17 {
		t.Errorf("export zamanı kullanılmamış: %v", ev.Time)
	}
}

func TestParseExit(t *testing.T) {
	ev, err := parseLine([]byte(sampleExit))
	if err != nil || ev == nil {
		t.Fatalf("parse başarısız: %v", err)
	}
	if ev.Type != event.TypeProcessExit {
		t.Errorf("tip yanlış: %s", ev.Type)
	}
	if ev.Message == "" {
		t.Error("exit mesajı boş")
	}
}

func TestParseKprobe(t *testing.T) {
	ev, err := parseLine([]byte(sampleKprobe))
	if err != nil || ev == nil {
		t.Fatalf("parse başarısız: %v", err)
	}
	if ev.Type != event.TypeAlert {
		t.Errorf("kprobe alert'e çevrilmeliydi: %s", ev.Type)
	}
	if ev.Severity != "critical" {
		t.Errorf("SIGKILL aksiyonu critical olmalıydı: %s", ev.Severity)
	}
	if ev.Fields["policy_name"] != "deny-shadow-read" {
		t.Errorf("policy adı eksik: %+v", ev.Fields)
	}
}

func TestParseUnknownAndGarbage(t *testing.T) {
	if ev, err := parseLine([]byte(`{"process_loader":{"pid":1}}`)); err != nil || ev != nil {
		t.Errorf("bilinmeyen tip sessizce atlanmalıydı: ev=%v err=%v", ev, err)
	}
	if ev, _ := parseLine([]byte(`bozuk json{{`)); ev != nil {
		t.Error("bozuk JSON event üretmemeliydi")
	}
}

// TestTailFollow, dosyaya sonradan eklenen satırların yayınlandığını ve
// başlangıçta var olan (eski) satırların atlandığını doğrular.
func TestTailFollow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tetragon.log")
	if err := os.WriteFile(path, []byte(sampleExec+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := make(chan *event.Event, 16)
	tail := New(path, func(ev *event.Event) { got <- ev })
	tail.Start()
	defer tail.Close()

	// Tailer'ın dosya sonuna konumlanması için kısa bekleme.
	time.Sleep(300 * time.Millisecond)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(sampleKprobe + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	select {
	case ev := <-got:
		if ev.Type != event.TypeAlert {
			t.Errorf("kprobe bekleniyordu, %s geldi", ev.Type)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("eklenen satır yayınlanmadı")
	}

	// Başlangıçtaki eski exec satırı yayınlanmamış olmalı.
	select {
	case ev := <-got:
		t.Errorf("beklenmeyen ikinci event: %s", ev.Type)
	default:
	}
}
