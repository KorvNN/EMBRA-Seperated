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
	// İkinci gerçek exec de ayrı alarmdır; presentation katmanı isterse gruplar.
	c.Handle(ev(event.TypeProcessExec, 100, 1, "/memfd:x (deleted)", nil))
	if len(*out) != 2 {
		t.Fatalf("tekrarlanan gerçek fileless exec alarmı kayboldu: %d", len(*out))
	}
}

func TestFilelessWithoutMemfdRecordStillFires(t *testing.T) {
	// Gözlemci memfd_create sonrasında başlamış olsa bile yol tek başına yeterli.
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

// setidEv, verilen comm ve teknikle bir setid event'i kurar (ev helper'ı
// Comm alanını setlemez; privesc allowlist'i comm'a bakar).
func setidEv(pid, ppid uint32, comm, technique string) *event.Event {
	e := ev(event.TypeSetID, pid, ppid, "", map[string]string{"technique": technique})
	e.Comm = comm
	return e
}

func TestPrivescShellChain(t *testing.T) {
	// Zafiyetli servis root'a yükselir (setuid 0), ardından kabuk açar —
	// sömürü sonrası kök kabuk. Alarm üretmeli (T1068).
	c, out, _ := newTest(0)
	c.Handle(setidEv(300, 1, "vuln-svc", "T1548.001"))
	c.Handle(ev(event.TypeProcessExec, 300, 1, "/bin/bash", nil))

	if len(*out) != 1 {
		t.Fatalf("privesc→shell 1 alarm üretmeliydi, %d geldi", len(*out))
	}
	a := (*out)[0]
	if a.Fields["correlation"] != "privesc_shell" || a.Fields["technique"] != "T1068" {
		t.Fatalf("beklenmeyen alarm: %+v", a.Fields)
	}
}

func TestPrivescChildShellChain(t *testing.T) {
	// Yükselen süreç kabuğu ÇOCUK olarak başlatırsa da yakalanmalı.
	c, out, _ := newTest(0)
	c.Handle(setidEv(310, 1, "exploit", "T1548.001"))
	c.Handle(ev(event.TypeProcessExec, 311, 310, "/bin/sh", nil))
	if len(*out) != 1 {
		t.Fatalf("yükselen ebeveynin kabuk çocuğu alarm üretmeliydi: %d", len(*out))
	}
}

func TestSudoDoesNotTriggerPrivesc(t *testing.T) {
	// Meşru sudo bash: sudo root'a geçer ama allowlist'te — alarm YOK.
	c, out, _ := newTest(0)
	c.Handle(setidEv(320, 1, "sudo", "T1548.001"))
	c.Handle(ev(event.TypeProcessExec, 320, 1, "/bin/bash", nil))
	if len(*out) != 0 {
		t.Fatalf("sudo→bash yanlış pozitif üretti: %d", len(*out))
	}
}

func TestPrivilegeDropDoesNotTrigger(t *testing.T) {
	// Yetki bırakma (root→daemon) T1548.001 taşımaz — kabuk açsa bile YOK.
	c, out, _ := newTest(0)
	c.Handle(setidEv(330, 1, "nginx", "")) // teknik yok = yükseltme değil
	c.Handle(ev(event.TypeProcessExec, 330, 1, "/bin/sh", nil))
	if len(*out) != 0 {
		t.Fatalf("yetki bırakma alarm üretmemeliydi: %d", len(*out))
	}
}

func TestRootkitEvasionChain(t *testing.T) {
	// Kernel modülü yükleme ardından log yolunda silme — rootkit + iz
	// temizleme. Alarm üretmeli (T1014).
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeModule, 400, 1, "", map[string]string{"variant": "init_module"}))
	c.Handle(ev(event.TypeUnlink, 400, 1, "", map[string]string{"path": "/var/log/auth.log"}))

	if len(*out) != 1 {
		t.Fatalf("rootkit+iz temizleme 1 alarm üretmeliydi, %d geldi", len(*out))
	}
	a := (*out)[0]
	if a.Severity != "critical" || a.Fields["correlation"] != "rootkit_evasion" || a.Fields["technique"] != "T1014" {
		t.Fatalf("beklenmeyen alarm: %+v", a.Fields)
	}
	// Aynı gizli-yetenek adımı ikinci log silmeyle tekrar kullanılmaz.
	c.Handle(ev(event.TypeUnlink, 400, 1, "", map[string]string{"path": "/var/log/syslog"}))
	if len(*out) != 1 {
		t.Fatalf("tüketilmiş rootkit adımı yeniden alarm üretti: %d", len(*out))
	}
	// Yeni bir gizli-yetenek + yeni silme ayrı gerçek zincirdir.
	c.Handle(ev(event.TypeBPF, 400, 1, "", map[string]string{"cmd": "BPF_PROG_LOAD"}))
	c.Handle(ev(event.TypeUnlink, 400, 1, "", map[string]string{"path": "/var/log/audit/audit.log"}))
	if len(*out) != 2 {
		t.Fatalf("ikinci taze rootkit zinciri yayınlanmadı: %d", len(*out))
	}
}

func TestCorrelationOutputIgnoresInputSeverity(t *testing.T) {
	run := func(severity string) *event.Event {
		c, out, _ := newTest(0)
		first := ev(event.TypeBPF, 402, 1, "", map[string]string{"cmd": "BPF_PROG_LOAD"})
		first.Severity = severity
		second := ev(event.TypeUnlink, 402, 1, "", map[string]string{"path": "/var/log/auth.log"})
		second.Severity = severity
		c.Handle(first)
		c.Handle(second)
		if len(*out) != 1 {
			t.Fatalf("severity=%q alarm sayısı=%d", severity, len(*out))
		}
		return (*out)[0]
	}
	low, critical := run("info"), run("critical")
	if low.Severity != critical.Severity || low.Message != critical.Message ||
		low.Fields["correlation"] != critical.Fields["correlation"] {
		t.Fatalf("girdi severity'si korelasyon çıktısını değiştirdi: low=%+v critical=%+v", low, critical)
	}
}

func TestRootkitEvasionDifferentPIDsIgnored(t *testing.T) {
	// NetworkManager/DNS ham soketi ile journald rotasyonundaki log silme
	// farklı süreçlerdir; pencere içinde olsalar da birleştirilmemeli.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeRawSock, 500, 1, "", nil))
	c.Handle(ev(event.TypeUnlink, 501, 1, "",
		map[string]string{"path": "/var/log/journal/system.journal"}))

	if len(*out) != 0 {
		t.Fatalf("farklı PID'ler rootkit_evasion alarmı üretmemeliydi: %d", len(*out))
	}
}

func TestRootkitEvasionRawSocketSamePID(t *testing.T) {
	// Aynı sürecin ham soket açıp log silmesi zinciri tamamlar.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeRawSock, 500, 1, "", nil))
	c.Handle(ev(event.TypeUnlink, 500, 1, "",
		map[string]string{"path": "/var/log/journal/system.journal"}))

	if len(*out) != 1 {
		t.Fatalf("aynı PID ham soket+log silme 1 alarm üretmeliydi, %d geldi", len(*out))
	}
	a := (*out)[0]
	if a.Severity != "critical" || a.Fields["correlation"] != "rootkit_evasion" {
		t.Fatalf("beklenmeyen alarm: %+v", a)
	}
}

func TestRootkitEvasionOutcomeGating(t *testing.T) {
	t.Run("başarısız AF_PACKET zinciri başlatmaz", func(t *testing.T) {
		c, out, _ := newTest(0)
		c.Handle(ev(event.TypeRawSock, 505, 1, "", map[string]string{
			"kind": "AF_PACKET", "outcome": "denied", "errno": "1",
		}))
		c.Handle(ev(event.TypeUnlink, 505, 1, "", map[string]string{
			"path": "/var/log/auth.log", "outcome": "success", "errno": "0",
		}))
		if len(*out) != 0 {
			t.Fatalf("başarısız AF_PACKET zincir üretmemeliydi: %+v", *out)
		}
	})

	t.Run("başarılı dizi zinciri tamamlar", func(t *testing.T) {
		c, out, _ := newTest(0)
		c.Handle(ev(event.TypeRawSock, 506, 1, "", map[string]string{
			"kind": "AF_PACKET", "outcome": "success", "errno": "0",
		}))
		c.Handle(ev(event.TypeUnlink, 506, 1, "", map[string]string{
			"path": "/var/log/auth.log", "outcome": "success", "errno": "0",
		}))
		if len(*out) != 1 || (*out)[0].Fields["correlation"] != "rootkit_evasion" {
			t.Fatalf("başarılı dizi rootkit_evasion üretmeliydi: %+v", *out)
		}
	})
}

// Aynı PID olsa bile gizli-yetenek yüklemesiyle log silme arasında pencere
// dolmuşsa zincir tetiklenmemeli (per-PID stealth kaydının süresi geçmeli).
func TestRootkitEvasionSamePIDWindowExpiry(t *testing.T) {
	c, out, clock := newTest(10 * time.Second)
	c.Handle(ev(event.TypeRawSock, 700, 1, "", nil))
	*clock = clock.Add(11 * time.Second) // pencere doldu
	c.Handle(ev(event.TypeUnlink, 700, 1, "",
		map[string]string{"path": "/var/log/auth.log"}))
	if len(*out) != 0 {
		t.Fatalf("pencere dışı aynı-PID zincir alarm üretmemeliydi: %d", len(*out))
	}
}

func TestUnlinkWithoutStealthIgnored(t *testing.T) {
	// Gizli yükleme olmadan tek başına log silme (logrotate vb.) — YOK.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeUnlink, 410, 1, "", map[string]string{"path": "/var/log/syslog"}))
	if len(*out) != 0 {
		t.Fatalf("gizli yükleme olmadan silme alarm üretmemeliydi: %d", len(*out))
	}
}

func TestStealthThenNonLogUnlinkIgnored(t *testing.T) {
	// eBPF yükleme + log-dışı yolda silme — iz temizleme değil, YOK.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeBPF, 420, 1, "", map[string]string{"cmd": "BPF_PROG_LOAD"}))
	c.Handle(ev(event.TypeUnlink, 420, 1, "", map[string]string{"path": "/home/user/tmpfile"}))
	if len(*out) != 0 {
		t.Fatalf("log-dışı silme alarm üretmemeliydi: %d", len(*out))
	}
}

func TestDataDestructionMassDeleteThenUnlink(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 800, 1, "/usr/bin/wiper", nil))
	c.Handle(ev(event.TypeMassDelete, 800, 1, "/usr/bin/wiper", nil))
	c.Handle(ev(event.TypeUnlink, 800, 1, "/usr/bin/wiper",
		map[string]string{"path": "/var/log/auth.log"}))

	if len(*out) != 1 {
		t.Fatalf("mass_delete→unlink zinciri 1 alarm üretmeliydi: %d", len(*out))
	}
	a := (*out)[0]
	if a.Severity != "critical" || a.Fields["rule_source"] != "correlation" ||
		a.Fields["correlation"] != "data_destruction" || a.Fields["chain"] != "wiper" {
		t.Fatalf("beklenmeyen data_destruction alarmı: %+v", a)
	}
	if !strings.Contains(a.Message, "wiper/anti-forensics") {
		t.Fatalf("alarm mesajı zinciri açıklamıyor: %q", a.Message)
	}
}

func TestFailedUnlinkDoesNotFeedDataDestruction(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeMassDelete, 805, 1, "/usr/bin/wiper", nil))
	c.Handle(ev(event.TypeUnlink, 805, 1, "/usr/bin/wiper", map[string]string{
		"path": "/var/log/auth.log", "outcome": "failed", "errno": "16",
	}))
	if len(*out) != 0 {
		t.Fatalf("başarısız unlink data_destruction üretmemeliydi: %+v", *out)
	}
	if dr := c.destruction[805]; !dr.unlinkAt.IsZero() {
		t.Fatalf("başarısız unlink state'i güncelledi: %+v", dr)
	}
}

func TestDataDestructionUnlinkThenMassDelete(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeUnlink, 801, 1, "", map[string]string{"path": "/etc/shadow"}))
	c.Handle(ev(event.TypeMassDelete, 801, 1, "", nil))
	if len(*out) != 1 || (*out)[0].Fields["correlation"] != "data_destruction" {
		t.Fatalf("unlink→mass_delete zinciri alarm üretmeliydi: %+v", *out)
	}
}

func TestDataDestructionDifferentPIDsIgnored(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeMassDelete, 810, 1, "", nil))
	c.Handle(ev(event.TypeUnlink, 811, 1, "", map[string]string{"path": "/var/log/syslog"}))
	if len(*out) != 0 {
		t.Fatalf("farklı PID'ler data_destruction alarmı üretmemeliydi: %d", len(*out))
	}
}

func TestDataDestructionWindowExpiry(t *testing.T) {
	c, out, clock := newTest(30 * time.Second)
	c.Handle(ev(event.TypeMassDelete, 820, 1, "", nil))
	*clock = clock.Add(31 * time.Second)
	c.Handle(ev(event.TypeUnlink, 820, 1, "", map[string]string{"path": "/var/log/syslog"}))
	if len(*out) != 0 {
		t.Fatalf("30 saniyelik pencere dışı zincir alarm üretmemeliydi: %d", len(*out))
	}
}

func TestDataDestructionPruneKeepsFreshUnlink(t *testing.T) {
	c, out, clock := newTest(30 * time.Second)
	c.destruction[825] = destructionRec{
		massDeleteAt: clock.Add(-31 * time.Second),
		unlinkAt:     clock.Add(-time.Second),
		path:         "/var/log/syslog",
	}
	c.pruneLocked(*clock)

	dr, ok := c.destruction[825]
	if !ok || !dr.massDeleteAt.IsZero() || dr.unlinkAt.IsZero() {
		t.Fatalf("budama taze unlink adımını korumalıydı: %+v", dr)
	}
	c.Handle(ev(event.TypeMassDelete, 825, 1, "", nil))
	if len(*out) != 1 || (*out)[0].Fields["correlation"] != "data_destruction" {
		t.Fatalf("yeni mass_delete taze unlink ile alarm üretmeliydi: %+v", *out)
	}
}

func TestDataDestructionRequiresFreshCausalPair(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeMassDelete, 830, 1, "", nil))
	c.Handle(ev(event.TypeUnlink, 830, 1, "", map[string]string{"path": "/var/log/a"}))
	c.Handle(ev(event.TypeMassDelete, 830, 1, "", nil))
	c.Handle(ev(event.TypeUnlink, 830, 1, "", map[string]string{"path": "/var/log/b"}))
	if len(*out) != 2 {
		t.Fatalf("iki taze nedensel çift iki alarm üretmeliydi: %d", len(*out))
	}
}

func TestDataDestructionProcessExitClearsState(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeMassDelete, 840, 1, "", nil))
	c.Handle(ev(event.TypeProcessExit, 840, 1, "", nil))
	if _, ok := c.destruction[840]; ok {
		t.Fatal("ProcessExit data_destruction durumunu temizlemeliydi")
	}
	c.Handle(ev(event.TypeUnlink, 840, 1, "", map[string]string{"path": "/var/log/syslog"}))
	if len(*out) != 0 {
		t.Fatalf("çıkış öncesi adım çıkış sonrasıyla birleşmemeliydi: %d", len(*out))
	}
}

func TestCredExfilChain(t *testing.T) {
	// Süreç /etc/shadow okur (T1003.008), ardından dışa bağlanır —
	// kimlik bilgisi sızdırma. Alarm üretmeli (T1552).
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeFileOpen, 500, 1, "",
		map[string]string{"path": "/etc/shadow", "technique": "T1003.008"}))
	c.Handle(ev(event.TypeNetConnect, 500, 1, "",
		map[string]string{"dst_ip": "203.0.113.9", "dst_port": "443"}))

	if len(*out) != 1 {
		t.Fatalf("cred_exfil 1 alarm üretmeliydi, %d geldi", len(*out))
	}
	a := (*out)[0]
	if a.Fields["correlation"] != "cred_exfil" || a.Fields["technique"] != "T1552" {
		t.Fatalf("beklenmeyen alarm: %+v", a.Fields)
	}
	// Aynı okuma kanıtı birden çok bağlantıda tekrar kullanılmaz.
	c.Handle(ev(event.TypeNetConnect, 500, 1, "",
		map[string]string{"dst_ip": "203.0.113.10", "dst_port": "443"}))
	if len(*out) != 1 {
		t.Fatalf("tüketilmiş credential-read yeniden alarm üretti: %d", len(*out))
	}
	// Yeni okuma + yeni bağlantı ayrı gerçek exfil zinciridir.
	c.Handle(ev(event.TypeFileOpen, 500, 1, "",
		map[string]string{"path": "/etc/shadow", "technique": "T1003.008"}))
	c.Handle(ev(event.TypeNetConnect, 500, 1, "",
		map[string]string{"dst_ip": "203.0.113.11", "dst_port": "443"}))
	if len(*out) != 2 {
		t.Fatalf("ikinci taze cred_exfil zinciri yayınlanmadı: %d", len(*out))
	}
}

func TestSSHKeyExfilChain(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeFileOpen, 510, 1, "",
		map[string]string{"path": "/home/u/.ssh/id_rsa", "technique": "T1552.004"}))
	c.Handle(ev(event.TypeNetConnect, 510, 1, "",
		map[string]string{"dst_ip": "198.51.100.4", "dst_port": "8080"}))
	if len(*out) != 1 {
		t.Fatalf("ssh key exfil alarm üretmeliydi: %d", len(*out))
	}
}

func TestCredReadWithoutConnectIgnored(t *testing.T) {
	// shadow okuma tek başına (meşru: passwd/PAM) — bağlantı yoksa alarm YOK.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeFileOpen, 520, 1, "",
		map[string]string{"path": "/etc/shadow", "technique": "T1003.008"}))
	if len(*out) != 0 {
		t.Fatalf("bağlantısız okuma alarm üretmemeliydi: %d", len(*out))
	}
}

func TestNonCredReadNoExfil(t *testing.T) {
	// Kimlik-bilgisi olmayan dosya okuma + bağlantı — exfil değil, YOK.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeFileOpen, 530, 1, "",
		map[string]string{"path": "/etc/hosts", "technique": ""}))
	c.Handle(ev(event.TypeNetConnect, 530, 1, "",
		map[string]string{"dst_ip": "203.0.113.9", "dst_port": "443"}))
	if len(*out) != 0 {
		t.Fatalf("kimlik-bilgisi olmayan okuma exfil üretmemeliydi: %d", len(*out))
	}
}

func TestLoopbackExfilIgnored(t *testing.T) {
	// shadow okuma + loopback bağlantı (yerel) — sızdırma değil, YOK.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeFileOpen, 540, 1, "",
		map[string]string{"path": "/etc/shadow", "technique": "T1003.008"}))
	c.Handle(ev(event.TypeNetConnect, 540, 1, "",
		map[string]string{"dst_ip": "127.0.0.1", "dst_port": "443"}))
	if len(*out) != 0 {
		t.Fatalf("loopback bağlantı exfil üretmemeliydi: %d", len(*out))
	}
}

func TestDownloadExecSiblingChain(t *testing.T) {
	// shell → curl(connect) → /tmp payload: curl ile payload kardeş süreçtir,
	// ortak parent + sıra + geçici yol zinciri alarm üretmeli.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 900, 1, "/bin/sh", nil))
	c.Handle(ev(event.TypeProcessExec, 901, 900, "/usr/bin/curl", nil))
	c.Handle(ev(event.TypeNetConnect, 901, 900, "",
		map[string]string{"dst_ip": "203.0.113.20", "dst_port": "443"}))
	payload := ev(event.TypeProcessExec, 902, 900, "/tmp/embra-payload", nil)
	payload.Message = "/tmp/embra-payload --silent"
	c.Handle(payload)

	if len(*out) != 1 {
		t.Fatalf("download→exec 1 alarm üretmeliydi: %d", len(*out))
	}
	a := (*out)[0]
	if a.Fields["correlation"] != "download_exec" || a.Fields["technique"] != "T1105" || a.Severity != "high" {
		t.Fatalf("beklenmeyen download_exec alarmı: %+v", a)
	}
	if !strings.Contains(a.Message, "curl") || !strings.Contains(a.Message, "/tmp/embra-payload") {
		t.Fatalf("alarm bağlamı eksik: %s", a.Message)
	}
}

func TestDownloadExecDirectReplacement(t *testing.T) {
	// Downloader aynı PID'de geçici payload'a exec olursa da zincir yakalanır.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 910, 1, "/usr/bin/wget", nil))
	c.Handle(ev(event.TypeNetConnect, 910, 1, "",
		map[string]string{"dst_ip": "198.51.100.30", "dst_port": "80"}))
	c.Handle(ev(event.TypeProcessExec, 910, 1, "/dev/shm/payload", nil))
	if len(*out) != 1 || (*out)[0].Fields["correlation"] != "download_exec" {
		t.Fatalf("aynı PID download→exec yakalanmalıydı: %+v", *out)
	}
}

func TestDownloadThenNormalSiblingIgnored(t *testing.T) {
	// curl sonrası normal sistem binary'si çalıştırmak yaygındır; geçici yol
	// kanıtı yoksa alarm üretilmez.
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 920, 1, "/bin/bash", nil))
	c.Handle(ev(event.TypeProcessExec, 921, 920, "/usr/bin/curl", nil))
	c.Handle(ev(event.TypeNetConnect, 921, 920, "",
		map[string]string{"dst_ip": "203.0.113.40", "dst_port": "443"}))
	c.Handle(ev(event.TypeProcessExec, 922, 920, "/usr/bin/grep", nil))
	if len(*out) != 0 {
		t.Fatalf("normal curl→grep yanlış pozitif üretti: %+v", *out)
	}
}

func TestDownloadExecDifferentParentIgnored(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 931, 930, "/usr/bin/curl", nil))
	c.Handle(ev(event.TypeNetConnect, 931, 930, "",
		map[string]string{"dst_ip": "203.0.113.50", "dst_port": "443"}))
	c.Handle(ev(event.TypeProcessExec, 941, 940, "/tmp/unrelated", nil))
	if len(*out) != 0 {
		t.Fatalf("farklı parent zinciri alarm üretmemeliydi: %+v", *out)
	}
}

func TestDownloadExecWindowExpiry(t *testing.T) {
	c, out, clock := newTest(5 * time.Second)
	c.Handle(ev(event.TypeProcessExec, 951, 950, "/usr/bin/wget", nil))
	c.Handle(ev(event.TypeNetConnect, 951, 950, "",
		map[string]string{"dst_ip": "198.51.100.60", "dst_port": "80"}))
	*clock = clock.Add(6 * time.Second)
	c.Handle(ev(event.TypeProcessExec, 952, 950, "/var/tmp/late-payload", nil))
	if len(*out) != 0 {
		t.Fatalf("pencere dışı download→exec alarm üretmemeliydi: %+v", *out)
	}
}

func TestDownloadLoopbackIgnored(t *testing.T) {
	c, out, _ := newTest(0)
	c.Handle(ev(event.TypeProcessExec, 961, 960, "/usr/bin/curl", nil))
	c.Handle(ev(event.TypeNetConnect, 961, 960, "",
		map[string]string{"dst_ip": "127.0.0.1", "dst_port": "8080"}))
	c.Handle(ev(event.TypeProcessExec, 962, 960, "/tmp/local-helper", nil))
	if len(*out) != 0 {
		t.Fatalf("loopback indirme zinciri alarm üretmemeliydi: %+v", *out)
	}
}
