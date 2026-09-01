package execmon

import (
	"encoding/binary"
	"os"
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
	pe := sample(kindExit, "curl", "")
	pe.Aux = 9
	ev := toEvent(pe, "kroven")
	if ev.Type != event.TypeProcessExit {
		t.Errorf("tip yanlış: %s", ev.Type)
	}
	if ev.Binary != "" {
		t.Errorf("exit'te binary boş olmalı: %q", ev.Binary)
	}
	if ev.Message == "" {
		t.Error("exit mesajı boş")
	}
	if ev.Fields["exit_code"] != "0" || ev.Fields["signal"] != "9" {
		t.Errorf("exit alanları yanlış: %+v", ev.Fields)
	}
}

func TestExitReason(t *testing.T) {
	cases := []struct {
		code uint32
		want string
	}{
		{0, ""},                // temiz çıkış — ek yok
		{1 << 8, " (kod 1)"},   // exit(1)
		{9, " (sinyal 9)"},     // SIGKILL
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
		{"/etc/shadow", oRdonly, "critical", true}, // gizli veri okuması bile kritik
		{"/etc/passwd", oRdonly, "", false},        // NSS okuması gürültü
		{"/etc/passwd", oWronly, "high", true},     // ama yazma önemli
		{"/etc/sudoers", oRdonly, "high", true},    // her sudo'da görünür
		{"/etc/sudoers.d/evil", oWronly | oCreat, "critical", true},
		{"/home/kroven/.ssh/id_rsa", oRdonly, "high", true}, // anahtar hırsızlığı
		{"/home/kroven/.ssh/authorized_keys", oWronly, "critical", true},
		{"/etc/ld.so.cache", oRdonly, "", false},         // liste dışı okuma
		{"/etc/hosts", oWronly | oTrunc, "medium", true}, // liste dışı ama /etc yazması
		{"/etc/cron.d/job", oRdonly, "medium", true},
		// Kalıcılık yolları: okuma gürültü (rapor yok), yazma kalıcılık.
		{"/etc/ld.so.preload", oRdonly, "", false},                 // loader her exec'te okur
		{"/etc/ld.so.preload", oWronly | oCreat, "critical", true}, // LD_PRELOAD rootkit
		{"/etc/systemd/system/x.service", oRdonly, "", false},
		{"/etc/systemd/system/x.service", oWronly | oCreat, "high", true},
		{"/etc/profile.d/x.sh", oWronly | oCreat, "high", true},
		{"/etc/rc.local", oWronly, "high", true},
	}
	for _, c := range cases {
		sev, ok := classifyOpen(c.path, c.flags)
		if sev != c.sev || ok != c.ok {
			t.Errorf("classifyOpen(%q, %#o) = (%q, %v), beklenen (%q, %v)",
				c.path, c.flags, sev, ok, c.sev, c.ok)
		}
	}
}

func TestFileTechnique(t *testing.T) {
	cases := []struct {
		path  string
		write bool
		want  string
	}{
		{"/etc/shadow", false, "T1003.008"},         // okuma = döküm
		{"/etc/shadow", true, "T1136"},              // yazma = hesap
		{"/home/u/.ssh/id_rsa", false, "T1552.004"}, // özel anahtar okuma
		{"/home/u/.ssh/authorized_keys", true, "T1098.004"},
		{"/etc/ld.so.preload", true, "T1574.006"},
		{"/etc/sudoers.d/x", true, "T1548.003"},
		{"/etc/cron.d/x", true, "T1053.003"},
		{"/etc/systemd/system/x.service", true, "T1543.002"},
		{"/etc/profile.d/x.sh", true, "T1546.004"},
		{"/etc/hosts", true, ""}, // eşleşme yok
	}
	for _, c := range cases {
		if got := fileTechnique(c.path, c.write); got != c.want {
			t.Errorf("fileTechnique(%q, write=%v) = %q, beklenen %q", c.path, c.write, got, c.want)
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
	if ev.Fields["path"] != "/etc/shadow" || ev.Fields["access"] != "read" {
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

func TestSetidEventLevels(t *testing.T) {
	// root → root: kimliği yeniden kurma (su/sudo) = medium
	pe := sample(kindSetID, "sudo", "")
	pe.UID, pe.Aux, pe.Aux2 = 0, 0, 0
	if ev := toEvent(pe, "root"); ev == nil || ev.Severity != "medium" {
		t.Fatalf("root→root medium olmalı: %+v", ev)
	}
	// kullanıcı → başka kullanıcı (root değil): dikkat çekmeyen = low
	pe.UID, pe.Aux = 1000, 1001
	if ev := toEvent(pe, "kroven"); ev == nil || ev.Severity != "low" {
		t.Fatalf("kullanıcı→kullanıcı low olmalı: %+v", ev)
	}
}

func TestPtraceUnknownRequest(t *testing.T) {
	// Filtre dışı bir istek kodu: REQ_<n> etiketiyle yine raporlanır (critical).
	pe := sample(kindPtrace, "weird", "")
	pe.Aux, pe.Aux2 = 999, 42
	ev := toEvent(pe, "kroven")
	if ev == nil || ev.Severity != "critical" {
		t.Fatalf("bilinmeyen ptrace isteği critical olmalı: %+v", ev)
	}
	if ev.Fields["request"] != "REQ_999" || ev.Fields["target_pid"] != "42" {
		t.Errorf("alanlar yanlış: %+v", ev.Fields)
	}
}

func TestModuleEvent(t *testing.T) {
	// init_module (Aux=0)
	pe := sample(kindModule, "insmod", "")
	pe.Aux = 0
	ev := toEvent(pe, "root")
	if ev == nil || ev.Type != event.TypeModule || ev.Severity != "high" {
		t.Fatalf("init_module yanlış: %+v", ev)
	}
	if ev.Fields["variant"] != "init_module" {
		t.Errorf("varyant yanlış: %+v", ev.Fields)
	}
	// finit_module (Aux=1)
	pe.Aux = 1
	if ev := toEvent(pe, "root"); ev == nil || ev.Fields["variant"] != "finit_module" {
		t.Errorf("finit_module varyantı yanlış: %+v", ev)
	}
}

func TestModuleDeleteVariant(t *testing.T) {
	// delete_module (Aux=2): modül adı filename'den okunur, iz silme şüphesi.
	pe := sample(kindModule, "rmmod", "rootkit")
	pe.Aux = 2
	ev := toEvent(pe, "root")
	if ev == nil || ev.Type != event.TypeModule || ev.Severity != "high" {
		t.Fatalf("delete_module yanlış: %+v", ev)
	}
	if ev.Fields["variant"] != "delete_module" || ev.Fields["name"] != "rootkit" {
		t.Errorf("alanlar yanlış: %+v", ev.Fields)
	}
}

func TestBPFEvent(t *testing.T) {
	pe := sample(kindBPF, "loader", "")
	pe.Aux = 5 // BPF_PROG_LOAD
	ev := toEvent(pe, "root")
	if ev == nil || ev.Type != event.TypeBPF || ev.Severity != "high" {
		t.Fatalf("bpf event yanlış: %+v", ev)
	}
}

func TestSetgidEvent(t *testing.T) {
	// root olmayan → root grubu (gid 0) = high
	pe := sample(kindSetGID, "exploit", "")
	pe.UID, pe.Aux, pe.Aux2 = 1000, 0, 0
	if ev := toEvent(pe, "kroven"); ev == nil || ev.Type != event.TypeSetGID || ev.Severity != "high" {
		t.Fatalf("kullanıcı→gid0 high olmalı: %+v", ev)
	}
	// başka bir gruba geçiş = info
	pe.Aux = 1001
	if ev := toEvent(pe, "kroven"); ev == nil || ev.Severity != "info" {
		t.Errorf("normal gid değişimi info olmalı: %+v", ev)
	}
	// -1 = değişiklik yok → event üretilmez
	pe.Aux, pe.Aux2 = ^uint32(0), 2
	if ev := toEvent(pe, "kroven"); ev != nil {
		t.Errorf("-1 hedefli setgid event üretmemeliydi: %+v", ev)
	}
	// varyant adı aux2'den
	pe.Aux, pe.Aux2 = 1000, 2
	if ev := toEvent(pe, "kroven"); ev.Fields["variant"] != "setresgid" {
		t.Errorf("varyant yanlış: %+v", ev.Fields)
	}
}

func TestMountEvent(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		aux      uint32
		severity string
		op       string
	}{
		{name: "systemd credential", target: "/run/credentials/example.service/token", aux: 1, severity: "low", op: "umount"},
		{name: "bwrap newroot", target: "/newroot/sys/kernel", severity: "low", op: "mount"},
		{name: "sandbox oldroot", target: "/oldroot/proc", severity: "low", op: "mount"},
		{name: "sıradan hedef", target: "/etc/x", severity: "medium", op: "mount"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pe := sample(kindMount, "mount", tt.target)
			pe.Aux = tt.aux
			ev := mountEvent(securityFromProc(pe), tt.target)
			if ev == nil || ev.Type != event.TypeMount || ev.Severity != tt.severity {
				t.Fatalf("mount event yanlış: %+v", ev)
			}
			if ev.Fields["op"] != tt.op || ev.Fields["target"] != tt.target || ev.Fields["technique"] != "T1611" {
				t.Errorf("alanlar yanlış: %+v", ev.Fields)
			}
		})
	}
}

func TestNSEvent(t *testing.T) {
	// user namespace = high, isim çözümlemesi
	pe := sample(kindNS, "unshare", "")
	pe.Aux, pe.Aux2 = 0x10000000|0x20000000, 0 // NEWUSER | NEWPID
	ev := toEvent(pe, "kroven")
	if ev == nil || ev.Type != event.TypeNamespace || ev.Severity != "high" {
		t.Fatalf("user ns high olmalı: %+v", ev)
	}
	if ev.Fields["namespaces"] != "user,pid" || ev.Fields["op"] != "unshare" {
		t.Errorf("ns alanları yanlış: %+v", ev.Fields)
	}
	// user'sız = medium, setns
	pe.Aux, pe.Aux2 = 0x40000000, 1 // NEWNET, setns
	if ev := toEvent(pe, "kroven"); ev.Severity != "medium" || ev.Fields["op"] != "setns" {
		t.Errorf("net setns medium olmalı: %+v", ev)
	}
}

func TestRawSockEvent(t *testing.T) {
	tests := []struct {
		name     string
		aux      uint32
		severity string
		kind     string
		message  string
	}{
		{name: "AF_PACKET", aux: 17, severity: "medium", kind: "AF_PACKET", message: "ham paket soketi (AF_PACKET) — paket dinleme yeteneği"},
		{name: "SOCK_RAW", aux: 2, severity: "low", kind: "SOCK_RAW", message: "ham IP soketi (SOCK_RAW) açıldı"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pe := sample(kindRawSock, "tcpdump", "")
			pe.Aux = tt.aux
			ev := toEvent(pe, "root")
			if ev == nil || ev.Type != event.TypeRawSock || ev.Severity != tt.severity {
				t.Fatalf("rawsock event yanlış: %+v", ev)
			}
			if ev.Message != tt.message {
				t.Errorf("mesaj yanlış: got %q, want %q", ev.Message, tt.message)
			}
			if ev.Fields["kind"] != tt.kind || ev.Fields["technique"] != "T1040" {
				t.Errorf("alanlar yanlış: %+v", ev.Fields)
			}
		})
	}
}

func TestUnlinkEvent(t *testing.T) {
	// /var/log altında silme = iz temizleme, high
	pe := sample(kindUnlink, "shred", "/var/log/auth.log")
	pe.Aux = 0
	ev := toEvent(pe, "root")
	if ev == nil || ev.Type != event.TypeUnlink || ev.Severity != "high" {
		t.Fatalf("unlink event yanlış: %+v", ev)
	}
	if ev.Fields["op"] != "unlink" || ev.Fields["path"] != "/var/log/auth.log" {
		t.Errorf("alanlar yanlış: %+v", ev.Fields)
	}
	pe.Aux = 1 // rename
	if ev := toEvent(pe, "root"); ev.Fields["op"] != "rename" {
		t.Errorf("rename op yanlış: %+v", ev.Fields)
	}
}

func TestAccessLabel(t *testing.T) {
	cases := []struct {
		flags uint32
		want  string
	}{
		{oRdonly, "read"},
		{oWronly, "write"},
		{oRdwr, "read-write"},
		{oWronly | oCreat, "write+create"},
		{oWronly | oTrunc, "write+truncate"},
		{oRdwr | oCreat | oTrunc, "read-write+create+truncate"},
	}
	for _, c := range cases {
		if got := accessLabel(c.flags); got != c.want {
			t.Errorf("accessLabel(%#o) = %q, beklenen %q", c.flags, got, c.want)
		}
	}
}

func TestDecodeOpenHowFlags(t *testing.T) {
	how := make([]byte, 24)
	binary.LittleEndian.PutUint64(how[:8], uint64(oWronly|oCreat|oTrunc))
	// mode ve resolve alanları flags decode'una karışmamalı.
	binary.LittleEndian.PutUint64(how[8:16], 0xffffffffffffffff)
	binary.LittleEndian.PutUint64(how[16:24], 0xaaaaaaaaaaaaaaaa)
	flags, ok := decodeOpenHowFlags(how)
	if !ok || flags != oWronly|oCreat|oTrunc {
		t.Fatalf("open_how flags=%#x ok=%v", flags, ok)
	}
	if _, ok := decodeOpenHowFlags(how[:7]); ok {
		t.Fatal("kısa open_how geçerli sayılmamalı")
	}
}

func TestSelfSuppressionTransitive(t *testing.T) {
	// EMBRA'nın kendi file_open olayı, tür ayrımından önce elenir.
	selfOpen := sample(kindOpen, "embra", "/etc/ssh/sshd_config")
	selfOpen.PID, selfOpen.PPID = selfPID, 1
	selfOpen.Aux = oRdonly
	if ev := toEvent(selfOpen, "root"); ev != nil {
		t.Fatalf("EMBRA'nın kendi file_open olayı elenmeliydi: %+v", ev)
	}
	selfMu.Lock()
	delete(selfTree, selfPID)
	selfMu.Unlock()

	// Doğrudan çocuğumuz (ppid == selfPID) elenir ve alt-ağaca kaydedilir.
	child := sample(kindExec, "nvidia-smi", "/usr/bin/nvidia-smi")
	child.PID, child.PPID = 90001, selfPID
	if ev := toEvent(child, "root"); ev != nil {
		t.Fatalf("kendi çocuğumuz elenmeliydi: %+v", ev)
	}
	// Onun çocuğu (ppid == 90001) geçişli olarak elenir.
	grand := sample(kindExec, "helper", "/usr/bin/helper")
	grand.PID, grand.PPID = 90002, 90001
	if ev := toEvent(grand, "root"); ev != nil {
		t.Fatalf("alt-ağaç geçişli elenmeliydi: %+v", ev)
	}
	// Bizden olmayan bir süreç (ppid alt-ağaçta değil) elenmez.
	other := sample(kindExec, "bash", "/usr/bin/bash")
	other.PID, other.PPID = 90003, 7777
	if ev := toEvent(other, "kroven"); ev == nil {
		t.Fatal("ilgisiz süreç elenmemeliydi")
	}
	// Çocuk çıkınca kayıttan düşer (harita şişmez).
	exit := sample(kindExit, "nvidia-smi", "")
	exit.PID, exit.PPID = 90001, selfPID
	toEvent(exit, "root")
	selfMu.Lock()
	_, still := selfTree[90001]
	selfMu.Unlock()
	if still {
		t.Error("çıkan yardımcı selfTree'den düşmeliydi")
	}
}

func TestMemfdThrottle(t *testing.T) {
	mk := func(pid uint32) *procEvent {
		pe := sample(kindMemfd, "firefox", "mozilla-ipc")
		pe.PID, pe.PPID = pid, 4000
		return pe
	}
	if ev := toEvent(mk(91001), "kroven"); ev == nil {
		t.Fatal("ilk memfd üretilmeliydi")
	}
	if ev := toEvent(mk(91001), "kroven"); ev != nil {
		t.Errorf("pencere içinde aynı süreçten ikinci memfd bastırılmalıydı: %+v", ev)
	}
	// Farklı süreç kendi penceresine sahiptir, etkilenmez.
	if ev := toEvent(mk(91002), "kroven"); ev == nil {
		t.Error("farklı süreç memfd'si bastırılmamalıydı")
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

func TestMassDeleteEvent(t *testing.T) {
	// Yalnız başarılı exit'lerle artan çekirdek hız sayacının bildirimi Go
	// tarafında mevcut severity/mesaj sözleşmesini aynen korur.
	pe := sample(kindMassDel, "cryptor", "")
	pe.Aux = 80 // eşik anındaki sayaç
	ev := toEvent(pe, "kroven")
	if ev == nil {
		t.Fatal("toplu imha olayı için event üretilmedi")
	}
	if ev.Type != event.TypeMassDelete || ev.Severity != "high" {
		t.Errorf("tip/severity yanlış: %s/%s", ev.Type, ev.Severity)
	}
	if ev.Fields["technique"] != "T1485" || ev.Fields["ops"] != "80" {
		t.Errorf("alanlar yanlış: %+v", ev.Fields)
	}
	if _, ok := ev.Fields["outcome"]; ok {
		t.Errorf("proc-ring mass_delete outcome taşımamalı: %+v", ev.Fields)
	}
}

func TestSecurityEventEnrichesProcessIdentity(t *testing.T) {
	pid := uint32(os.Getpid())
	wantBinary, wantComm := readExe(pid), readComm(pid)
	if wantBinary == "" || wantComm == "" {
		t.Skip("test sürecinin /proc kimliği okunamıyor")
	}

	// toEvent kendi sürecini normalde gürültü olarak bastırır; bu testte
	// gerçek /proc kaydını kullanabilmek için yalnız test süresince değiştir.
	selfMu.Lock()
	oldSelfPID := selfPID
	selfPID = ^uint32(0)
	selfMu.Unlock()
	t.Cleanup(func() {
		selfMu.Lock()
		selfPID = oldSelfPID
		delete(selfTree, pid)
		selfMu.Unlock()
	})

	pe := sample(kindMassDel, "Cache2 I/O", "")
	pe.PID = pid
	pe.Aux = 80
	ev := toEvent(pe, "kroven")
	if ev == nil {
		t.Fatal("mass_delete güvenlik event'i üretilmedi")
	}
	if ev.Binary != wantBinary || ev.Comm != wantComm {
		t.Fatalf("süreç kimliği zenginleştirilmedi: binary=%q comm=%q", ev.Binary, ev.Comm)
	}
	if ev.Fields["thread"] != "Cache2 I/O" {
		t.Fatalf("kernel thread adı korunmadı: %+v", ev.Fields)
	}
}

func TestSecurityRingSelfSuppression(t *testing.T) {
	se := &securityEvent{PID: selfPID, PPID: 1, UID: 0, Kind: kindOpen,
		Aux: oRdonly, Outcome: outcomeSuccess}
	copy(se.Comm[:], "embra")
	copy(se.Filename[:], "/etc/ssh/sshd_config")
	t.Cleanup(func() {
		selfMu.Lock()
		delete(selfTree, selfPID)
		selfMu.Unlock()
	})

	if ev := toSecurityEvent(se, "root"); ev != nil {
		t.Fatalf("security-ring self-PID olayı bastırılmalıydı: %+v", ev)
	}
}

func TestSecurityRingEnrichesProcessIdentity(t *testing.T) {
	pid := uint32(os.Getpid())
	wantBinary, wantComm := readExe(pid), readComm(pid)
	if wantBinary == "" || wantComm == "" {
		t.Skip("test sürecinin /proc kimliği okunamıyor")
	}

	selfMu.Lock()
	oldSelfPID := selfPID
	selfPID = ^uint32(0)
	selfMu.Unlock()
	t.Cleanup(func() {
		selfMu.Lock()
		selfPID = oldSelfPID
		delete(selfTree, pid)
		selfMu.Unlock()
	})

	se := &securityEvent{PID: pid, PPID: 1, UID: 1000, Kind: kindMount,
		Outcome: outcomeSuccess}
	copy(se.Comm[:], "sec-ring-thread")
	copy(se.Filename[:], "/etc/x")
	ev := toSecurityEvent(se, "kroven")
	if ev == nil {
		t.Fatal("security-ring güvenlik event'i üretilmedi")
	}
	if ev.Binary != wantBinary || ev.Comm != wantComm {
		t.Fatalf("security-ring kimliği zenginleştirilmedi: binary=%q comm=%q", ev.Binary, ev.Comm)
	}
	if ev.Fields["thread"] != "sec-ring-thread" {
		t.Fatalf("security-ring thread adı korunmadı: %+v", ev.Fields)
	}
}
