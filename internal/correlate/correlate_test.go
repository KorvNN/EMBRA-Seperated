package correlate

import (
	"strings"
	"testing"
	"time"

	"embra/internal/event"
)

// newTest, sahte saatli bir Correlator ve yayınlanan alarmların listesini döndürür.
func newTest(window time.Duration) (*Correlator, *[]*event.Event, *time.Time) {
	var out []*event.Event
	clock := time.Date(2026, 7, 10, 12, 0, 0, 0, time.UTC)
	c := New(window, func(ev *event.Event) { out = append(out, ev) })
	c.now = func() time.Time { return clock }
	return c, &out, &clock
}

func ev(typ string, pid, ppid uint32, binary string, fields map[string]string) *event.Event {
	e := event.New(event.SourceEmbra, typ)
	e.PID = pid
	e.PPID = ppid
	e.Binary = binary
	e.Fields = fields
	return e
}

func TestFilelessMemfdExec(t *testing.T) {
	c, out, _ := newTest(0)

	c.Handle(ev(event.TypeMemfd, 100, 1, "", nil))
	c.Handle(ev(event.TypeProcessExec, 100, 1, "/proc/self/fd/4", nil))

	if len(*out) != 1 {
		t.Fatalf("1 alarm bekleniyordu, %d geldi", len(*out))
	}
	a := (*out)[0]
	if a.Severity != "critical" || a.Fields["correlation"] != "fileless_exec" {
		t.Fatalf("beklenmeyen alarm: %+v", a)
	}
	// Aynı PID'in tekrarı dedup'a takılmalı.
	c.Handle(ev(event.TypeProcessExec, 100, 1, "/memfd:x (deleted)", nil))
	if len(*out) != 1 {
		t.Fatalf("dedup çalışmadı: %d alarm", len(*out))
	}
}

func TestFilelessWithoutMemfdRecordStillFires(t *testing.T) {
	// memfd event'i throttle'a takılmış olabilir — yol tek başına yeterli.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 200, 1, "/memfd:payload (deleted)", nil))
	if len(*out) != 1 {
		t.Fatalf("memfd yolu exec'i alarm üretmeliydi, %d geldi", len(*out))
	}
}

func TestProcFdExecWithoutMemfdIgnored(t *testing.T) {
	// systemd her servisi /proc/self/fd/N ile başlatır (systemd-executor) —
	// memfd kaydı olmadan bu yol alarm ÜRETMEMELİ.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 210, 1, "/proc/self/fd/18", nil))
	if len(*out) != 0 {
		t.Fatalf("memfd'siz /proc/fd exec'i alarm üretmemeliydi: %d", len(*out))
	}
}

func TestSystemdExecutorNotFlagged(t *testing.T) {
	// systemd (pid 1) servis başlatma mekanizması: memfd_create
	// "sd-executor-state" + çocukta /proc/self/fd exec — alarm ÜRETMEMELİ.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeMemfd, 1, 0, "",
		map[string]string{"name": "sd-executor-state"}))
	c.Handle(ev(event.TypeProcessExec, 230, 1, "/proc/self/fd/18", nil))
	if len(*out) != 0 {
		t.Fatalf("systemd-executor deseni alarm üretmemeliydi: %d", len(*out))
	}
	// Ama farklı adlı ebeveyn memfd'si + çocukta fd exec zincirdir.
	c.Handle(ev(event.TypeMemfd, 240, 1, "",
		map[string]string{"name": "payload"}))
	c.Handle(ev(event.TypeProcessExec, 241, 240, "/proc/self/fd/4", nil))
	if len(*out) != 1 {
		t.Fatalf("ebeveyn memfd + çocuk fd exec alarm üretmeliydi: %d", len(*out))
	}
}

func TestShellReplacedByExecNotFlagged(t *testing.T) {
	// sh -c "exec node ..." aynı PID'de kalır: kabuk node'a dönüştükten
	// sonra bağlantı kurması ters kabuk DEĞİLDİR.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 220, 1, "/usr/bin/sh", nil))
	c.Handle(ev(event.TypeProcessExec, 220, 1, "/usr/bin/node", nil))
	c.Handle(ev(event.TypeNetConnect, 220, 1, "",
		map[string]string{"dst_ip": "142.251.38.234", "dst_port": "443"}))
	if len(*out) != 0 {
		t.Fatalf("exec sonrası eski kabuk kaydı alarm üretmemeliydi: %d", len(*out))
	}
}

func TestShellThenConnect(t *testing.T) {
	c, out, _ := newTest(0)

	c.Handle(ev(event.TypeProcessExec, 300, 299, "/usr/bin/bash", nil))
	c.Handle(ev(event.TypeNetConnect, 300, 299, "",
		map[string]string{"dst_ip": "203.0.113.7", "dst_port": "4444"}))

	if len(*out) != 1 {
		t.Fatalf("1 alarm bekleniyordu, %d geldi", len(*out))
	}
	a := (*out)[0]
	if a.Severity != "high" || a.Fields["correlation"] != "revshell" {
		t.Fatalf("beklenmeyen alarm: %+v", a)
	}
	if !strings.Contains(a.Message, "203.0.113.7:4444") {
		t.Fatalf("mesajda hedef yok: %s", a.Message)
	}
}

func TestShellConnectLoopbackIgnored(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 310, 1, "/usr/bin/zsh", nil))
	c.Handle(ev(event.TypeNetConnect, 310, 1, "",
		map[string]string{"dst_ip": "127.0.0.1", "dst_port": "8080"}))
	if len(*out) != 0 {
		t.Fatalf("loopback alarm üretmemeliydi: %d", len(*out))
	}
}

func TestNetToolSpawnsShell(t *testing.T) {
	c, out, _ := newTest(0)

	// nc dışa bağlanır, sonra kabuk çocuğu başlatır (nc -e deseni).
	c.Handle(ev(event.TypeProcessExec, 400, 1, "/usr/bin/nc", nil))
	c.Handle(ev(event.TypeNetConnect, 400, 1, "",
		map[string]string{"dst_ip": "198.51.100.9", "dst_port": "9001"}))
	c.Handle(ev(event.TypeProcessExec, 401, 400, "/bin/sh", nil))

	if len(*out) != 1 {
		t.Fatalf("1 alarm bekleniyordu, %d geldi", len(*out))
	}
	a := (*out)[0]
	if a.Fields["correlation"] != "revshell" {
		t.Fatalf("beklenmeyen alarm: %+v", a)
	}
	if !strings.Contains(a.Fields["chain"], "nc → sh") {
		t.Fatalf("zincir metni eksik: %q", a.Fields["chain"])
	}
}

func TestBrowserSpawnsShellNoAlert(t *testing.T) {
	// Tarayıcı sürekli bağlanır ve ara sıra kabuk açar (xdg-open) —
	// ağ aracı listesinde olmadığı için alarm ÜRETMEMELİ.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 500, 1, "/usr/lib/firefox/firefox", nil))
	c.Handle(ev(event.TypeNetConnect, 500, 1, "",
		map[string]string{"dst_ip": "142.250.1.1", "dst_port": "443"}))
	c.Handle(ev(event.TypeProcessExec, 501, 500, "/bin/sh", nil))
	if len(*out) != 0 {
		t.Fatalf("tarayıcı zinciri alarm üretmemeliydi: %d", len(*out))
	}
}

func TestWindowExpiry(t *testing.T) {
	c, out, clock := newTest(10 * time.Second)

	c.Handle(ev(event.TypeProcessExec, 600, 1, "/usr/bin/bash", nil))
	*clock = clock.Add(11 * time.Second) // pencere doldu
	c.Handle(ev(event.TypeNetConnect, 600, 1, "",
		map[string]string{"dst_ip": "203.0.113.7", "dst_port": "4444"}))

	if len(*out) != 0 {
		t.Fatalf("pencere dışı zincir alarm üretmemeliydi: %d", len(*out))
	}
}

func TestExitCleansState(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 700, 1, "/usr/bin/bash", nil))
	c.Handle(ev(event.TypeProcessExit, 700, 1, "", nil))
	c.Handle(ev(event.TypeNetConnect, 700, 1, "",
		map[string]string{"dst_ip": "203.0.113.7", "dst_port": "4444"}))
	if len(*out) != 0 {
		t.Fatalf("exit sonrası eski durum alarm üretmemeliydi: %d", len(*out))
	}
}

func TestAlertsIgnored(t *testing.T) {
	c, out, _ := newTest(0)
	a := ev(event.TypeAlert, 800, 1, "/usr/bin/bash", nil)
	c.Handle(a)
	c.Handle(ev(event.TypeNetConnect, 800, 1, "",
		map[string]string{"dst_ip": "203.0.113.7", "dst_port": "1"}))
	if len(*out) != 0 {
		t.Fatalf("alert girdisi durum oluşturmamalı: %d", len(*out))
	}
}
