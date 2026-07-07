package rules

import (
	"path/filepath"
	"testing"
)

func testConfig() *Config {
	return &Config{
		Learning: Learning{MinUptimeMinutes: 0, RejectIfLolbinActive: true},
		Profiles: map[string]Profile{
			"nginx": {
				Expected:  []string{"read", "write", "accept"},
				Forbidden: []string{"execve", "ptrace"},
				Severity:  "high",
			},
		},
		Lolbins: []Lolbin{
			{Name: "bash", Combinations: []Combination{
				{Syscalls: []string{"socket", "connect"}, Description: "Shell outbound connection", Severity: "critical"},
			}},
		},
	}
}

func syscallSet(names ...string) map[string]uint64 {
	m := make(map[string]uint64, len(names))
	for _, n := range names {
		m[n] = 1
	}
	return m
}

// syscallSetExec, syscallSet gibi ama execve gerçek kullanım sayılır
// (başlangıç exec'i + sürecin kendi exec'i → sayaç 2).
func syscallSetExec(names ...string) map[string]uint64 {
	m := syscallSet(names...)
	if _, ok := m["execve"]; ok {
		m["execve"] = 2
	}
	return m
}

// findAlert, belirli bir kaynak+process eşleşen ilk alarmı döndürür.
func findAlert(alerts []Alert, source, process string) *Alert {
	for i := range alerts {
		if alerts[i].Source == source && alerts[i].Process == process {
			return &alerts[i]
		}
	}
	return nil
}

func TestProfileForbidden(t *testing.T) {
	e := New(testConfig())
	// execve=2: süreç kendi başlangıcının ötesinde exec yapmış.
	sys := syscallSet("read", "execve")
	sys["execve"] = 2
	alerts := e.checkProfile(ProcessProfile{PID: 1, Name: "nginx", Syscalls: sys})
	if len(alerts) != 1 {
		t.Fatalf("1 profil alarmı bekleniyordu, %d alındı", len(alerts))
	}
	if alerts[0].Severity != "high" || alerts[0].Source != SourceProfile {
		t.Fatalf("beklenmeyen alarm: %+v", alerts[0])
	}
	if len(alerts[0].Syscalls) != 1 || alerts[0].Syscalls[0] != "execve" {
		t.Fatalf("tetikleyen syscall execve olmalı: %+v", alerts[0].Syscalls)
	}
}

func TestLaunchExecveNotForbidden(t *testing.T) {
	e := New(testConfig())
	// execve=1 sürecin kendi başlangıcıdır; yasaklı sayılmaz (curl gibi
	// exec'le doğan her süreç aksi halde alarm üretirdi).
	alerts := e.checkProfile(ProcessProfile{PID: 2, Name: "nginx", Syscalls: syscallSet("read", "execve")})
	if len(alerts) != 0 {
		t.Fatalf("başlangıç execve'si alarm üretmemeliydi: %+v", alerts)
	}
	// Aynı ölçü LOLBin kombinasyonlarında da geçerli.
	cfg := testConfig()
	cfg.Lolbins = append(cfg.Lolbins, Lolbin{Name: "curl", Combinations: []Combination{
		{Syscalls: []string{"connect", "execve"}, Description: "Download and execute", Severity: "critical"},
	}})
	e2 := New(cfg)
	if a := e2.checkLolbins(ProcessProfile{PID: 3, Name: "curl", Syscalls: syscallSet("connect", "execve")}); len(a) != 0 {
		t.Fatalf("sıradan curl LOLBin alarmı üretmemeliydi: %+v", a)
	}
	sys := syscallSet("connect", "execve")
	sys["execve"] = 2
	if a := e2.checkLolbins(ProcessProfile{PID: 4, Name: "curl", Syscalls: sys}); len(a) != 1 {
		t.Fatalf("gerçek exec'li curl alarm üretmeliydi: %+v", a)
	}
}

func TestProfileClean(t *testing.T) {
	e := New(testConfig())
	alerts := e.checkProfile(ProcessProfile{PID: 1, Name: "nginx", Syscalls: syscallSet("read", "write", "accept")})
	if len(alerts) != 0 {
		t.Fatalf("temiz profil için alarm beklenmiyordu: %+v", alerts)
	}
}

func TestLolbinCombination(t *testing.T) {
	e := New(testConfig())
	// socket+connect birlikte → critical
	alerts := e.checkLolbins(ProcessProfile{PID: 7, Name: "bash", Syscalls: syscallSet("socket", "connect", "read")})
	if len(alerts) != 1 || alerts[0].Severity != "critical" {
		t.Fatalf("critical LOLBin alarmı bekleniyordu: %+v", alerts)
	}
	// sadece socket → alarm yok
	if a := e.checkLolbins(ProcessProfile{PID: 8, Name: "bash", Syscalls: syscallSet("socket")}); len(a) != 0 {
		t.Fatalf("eksik kombinasyon alarm üretmemeli: %+v", a)
	}
}

func TestBaselineDeviation(t *testing.T) {
	e := New(testConfig()) // MinUptimeMinutes=0 → ilk Evaluate'te finalize
	// 1. tur: baseline öğrenilir (myapp: read, write).
	e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read", "write")}})
	if !e.baselineReady {
		t.Fatal("baseline finalize edilmeliydi")
	}
	// 2. tur: yeni bir syscall (execve) → sapma alarmı.
	alerts := e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSetExec("read", "write", "execve")}})
	a := findAlert(alerts, SourceBaseline, "myapp")
	if a == nil {
		t.Fatalf("baseline sapma alarmı bekleniyordu: %+v", alerts)
	}
	if len(a.Syscalls) != 1 || a.Syscalls[0] != "execve" {
		t.Fatalf("sapma execve olmalı: %+v", a.Syscalls)
	}
}

func TestBaselineMinimumDeviationThreshold(t *testing.T) {
	cfg := testConfig()
	cfg.Learning.MinDeviationSyscalls = 2
	e := New(cfg)
	e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read")}})

	// Tek yeni syscall eşik altında: gürültü olarak bastırılır.
	if a := findAlert(e.Evaluate([]ProcessProfile{{
		PID: 100, Name: "myapp", Syscalls: syscallSet("read", "write"),
	}}), SourceBaseline, "myapp"); a != nil {
		t.Fatalf("tek sapma eşik=2 iken alarm üretmemeliydi: %+v", a)
	}

	// İki yeni syscall birlikte anlamlı sapmadır.
	a := findAlert(e.Evaluate([]ProcessProfile{{
		PID: 100, Name: "myapp", Syscalls: syscallSet("read", "write", "connect"),
	}}), SourceBaseline, "myapp")
	if a == nil || len(a.Syscalls) != 2 {
		t.Fatalf("iki sapma alarm üretmeliydi: %+v", a)
	}
}

func TestBaselineIgnoredProcess(t *testing.T) {
	cfg := testConfig()
	cfg.Learning.IgnoreProcesses = []string{"noisy-agent"}
	e := New(cfg)
	e.Evaluate([]ProcessProfile{{PID: 200, Name: "noisy-agent", Syscalls: syscallSet("read")}})
	alerts := e.Evaluate([]ProcessProfile{{
		PID: 200, Name: "noisy-agent", Syscalls: syscallSetExec("read", "connect", "execve"),
	}})
	if a := findAlert(alerts, SourceBaseline, "noisy-agent"); a != nil {
		t.Fatalf("muaf süreç baseline sapması üretmemeliydi: %+v", a)
	}
}

func TestBaselineDeviationDefaultThresholdIsOne(t *testing.T) {
	e := New(&Config{})
	if e.cfg.Learning.MinDeviationSyscalls != 1 {
		t.Fatalf("eksik eşik geriye uyumlu olarak 1 olmalı: %d", e.cfg.Learning.MinDeviationSyscalls)
	}
}

func TestPoisonedBaselineRejected(t *testing.T) {
	e := New(testConfig())
	// Öğrenme anında nginx zaten yasaklı execve kullanıyor → baseline'a alınmamalı.
	e.Evaluate([]ProcessProfile{{PID: 1, Name: "nginx", Syscalls: syscallSetExec("read", "execve")}})
	if _, ok := e.baseline["nginx"]; ok {
		t.Fatal("zehirli nginx profili baseline'a alınmamalıydı")
	}
}

func TestApproveStopsDeviation(t *testing.T) {
	e := New(testConfig())
	e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read", "write")}})
	// execve sapması alarm üretir…
	procs := []ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSetExec("read", "write", "execve")}}
	if a := findAlert(e.Evaluate(procs), SourceBaseline, "myapp"); a == nil {
		t.Fatal("onay öncesi sapma alarmı bekleniyordu")
	}
	// …kullanıcı onaylayınca aynı sapma sessizleşir.
	if err := e.Approve("myapp", []string{"execve"}); err != nil {
		t.Fatalf("approve başarısız: %v", err)
	}
	if a := findAlert(e.Evaluate(procs), SourceBaseline, "myapp"); a != nil {
		t.Fatalf("onaylı syscall alarm üretmemeliydi: %+v", a)
	}
	// Onay snapshot'ta "approved" olarak görünür.
	for _, p := range e.BaselineSnapshot().Processes {
		if p.Name == "myapp" {
			if len(p.Approved) != 1 || p.Approved[0] != "execve" {
				t.Fatalf("approved kümesi beklenen değil: %+v", p.Approved)
			}
			return
		}
	}
	t.Fatal("myapp snapshot'ta bulunamadı")
}

func TestApproveDoesNotCreateProfile(t *testing.T) {
	e := New(testConfig())
	e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read")}})
	// Hiç öğrenilmemiş bir süreci onaylamak yeni profil AÇMAMALI —
	// tek syscall'lık profil diğer tüm syscall'ları sapma yapar.
	if err := e.Approve("ghost", []string{"read"}); err != nil {
		t.Fatalf("approve başarısız: %v", err)
	}
	if _, ok := e.baseline["ghost"]; ok {
		t.Fatal("onay, profili olmayan süreç için baseline girdisi açmamalıydı")
	}
	alerts := e.Evaluate([]ProcessProfile{{PID: 7, Name: "ghost", Syscalls: syscallSet("read", "write", "openat")}})
	if a := findAlert(alerts, SourceBaseline, "ghost"); a != nil {
		t.Fatalf("profilsiz süreç sapma alarmı üretmemeliydi: %+v", a)
	}
}

func TestBaselinePersistRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")

	e1 := New(testConfig())
	if _, err := e1.LoadBaseline(path); err != nil {
		t.Fatalf("ilk yükleme (dosya yok) hata vermemeliydi: %v", err)
	}
	// Finalize → diske yazılır.
	e1.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read", "write")}})
	if err := e1.Approve("myapp", []string{"execve"}); err != nil {
		t.Fatalf("approve başarısız: %v", err)
	}

	// "Restart": yeni motor kayıtlı baseline'ı yükler, öğrenmeyi atlar.
	cfg := testConfig()
	cfg.Learning.MinUptimeMinutes = 999 // öğrenme normalde saatler sürecekti
	e2 := New(cfg)
	ready, err := e2.LoadBaseline(path)
	if err != nil {
		t.Fatalf("kayıtlı baseline yüklenemedi: %v", err)
	}
	if !ready || !e2.baselineReady {
		t.Fatal("kayıtlı baseline ready olarak yüklenmeliydi (öğrenme atlanır)")
	}
	// Onaylı execve restart sonrası da alarm üretmez; yeni bir syscall üretir.
	procs := []ProcessProfile{{PID: 5, Name: "myapp", Syscalls: syscallSetExec("read", "write", "execve", "ptrace")}}
	a := findAlert(e2.Evaluate(procs), SourceBaseline, "myapp")
	if a == nil {
		t.Fatal("ptrace sapması alarm üretmeliydi")
	}
	if len(a.Syscalls) != 1 || a.Syscalls[0] != "ptrace" {
		t.Fatalf("sapma yalnız ptrace olmalıydı (execve onaylı): %+v", a.Syscalls)
	}
}

func TestBaselineDisable(t *testing.T) {
	e := New(testConfig())
	e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read")}})
	if err := e.SetBaselineEnabled(false); err != nil {
		t.Fatalf("kapatma başarısız: %v", err)
	}
	// Motor kapalıyken sapma alarmı üretilmez…
	procs := []ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSetExec("read", "execve")}}
	if a := findAlert(e.Evaluate(procs), SourceBaseline, "myapp"); a != nil {
		t.Fatalf("motor kapalıyken alarm üretilmemeliydi: %+v", a)
	}
	// …açılınca tespit geri gelir.
	if err := e.SetBaselineEnabled(true); err != nil {
		t.Fatalf("açma başarısız: %v", err)
	}
	if a := findAlert(e.Evaluate(procs), SourceBaseline, "myapp"); a == nil {
		t.Fatal("motor açılınca sapma alarmı beklenirdi")
	}
}

func TestImportReplaceAndAdd(t *testing.T) {
	e := New(testConfig())
	e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read")}})

	exported := []byte(`{"ready":true,"baseline":{"myapp":["read","write","execve"],"other":["openat"]},"approved":{"myapp":["execve"]}}`)

	// add: myapp zaten var → dokunulmaz, yalnız other eklenir.
	n, err := e.Import(exported, "add")
	if err != nil || n != 1 {
		t.Fatalf("add modunda 1 profil eklenmeliydi: n=%d err=%v", n, err)
	}
	if _, hasWrite := e.baseline["myapp"]["write"]; hasWrite {
		t.Fatal("add modu var olan myapp profilinin üstüne yazmamalıydı")
	}
	if _, ok := e.baseline["other"]; !ok {
		t.Fatal("add modu olmayan other profilini eklemeliydi")
	}

	// replace: her şey dosyadakiyle değişir.
	n, err = e.Import(exported, "replace")
	if err != nil || n != 2 {
		t.Fatalf("replace modunda 2 profil beklenirdi: n=%d err=%v", n, err)
	}
	if _, hasWrite := e.baseline["myapp"]["write"]; !hasWrite {
		t.Fatal("replace modu myapp profilini dosyadakiyle değiştirmeliydi")
	}
	if !e.baselineReady {
		t.Fatal("import sonrası motor ready olmalıydı")
	}

	// Export → Import roundtrip bozulmadan çalışmalı.
	out, err := e.ExportJSON()
	if err != nil {
		t.Fatalf("export başarısız: %v", err)
	}
	if _, err := e.Import(out, "replace"); err != nil {
		t.Fatalf("export edilen dosya geri yüklenemedi: %v", err)
	}
	if _, err := e.Import([]byte(`{"baseline":{}}`), "replace"); err == nil {
		t.Fatal("boş baseline import hata vermeliydi")
	}
}

func TestLolbinBlocksFinalize(t *testing.T) {
	e := New(testConfig()) // reject_if_lolbin_active = true
	// bash socket+connect → aktif LOLBin alarmı; baseline finalize edilmemeli.
	e.Evaluate([]ProcessProfile{{PID: 7, Name: "bash", Syscalls: syscallSet("socket", "connect")}})
	if e.baselineReady {
		t.Fatal("aktif LOLBin varken baseline finalize edilmemeliydi")
	}
}

func TestBaselineReset(t *testing.T) {
	e := New(testConfig())
	e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read")}})

	// Profil donduruldu: yeni syscall sapma üretir.
	procs := []ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSetExec("read", "execve")}}
	if a := findAlert(e.Evaluate(procs), SourceBaseline, "myapp"); a == nil {
		t.Fatal("reset öncesi sapma alarmı bekleniyordu")
	}

	if err := e.ResetBaseline(); err != nil {
		t.Fatalf("reset başarısız: %v", err)
	}
	if s := e.BaselineSnapshot(); s.Ready {
		t.Fatal("reset sonrası öğrenme yeniden başlamalıydı (ready=false)")
	}
	// Yeniden öğrenme mevcut davranışı (execve dahil) normal olarak alır.
	if a := findAlert(e.Evaluate(procs), SourceBaseline, "myapp"); a != nil {
		t.Fatalf("yeniden öğrenme sonrası eski sapma alarmı kalmamalıydı: %+v", a)
	}
}

func TestUnapproveRestoresDeviation(t *testing.T) {
	e := New(testConfig())
	e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read", "write")}})
	procs := []ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSetExec("read", "write", "execve")}}
	// Onayla → sapma sessizleşir.
	if err := e.Approve("myapp", []string{"execve"}); err != nil {
		t.Fatalf("approve başarısız: %v", err)
	}
	if a := findAlert(e.Evaluate(procs), SourceBaseline, "myapp"); a != nil {
		t.Fatalf("onaylı syscall alarm üretmemeliydi: %+v", a)
	}
	// Onayı geri al → aynı sapma yeniden alarm üretir.
	if err := e.Unapprove("myapp", []string{"execve"}); err != nil {
		t.Fatalf("unapprove başarısız: %v", err)
	}
	if a := findAlert(e.Evaluate(procs), SourceBaseline, "myapp"); a == nil {
		t.Fatal("onay geri alınınca sapma alarmı yeniden bekleniyordu")
	}
	// approved kümesinden düşmeli.
	for _, p := range e.BaselineSnapshot().Processes {
		if p.Name == "myapp" && len(p.Approved) != 0 {
			t.Fatalf("onay kaldırılmalıydı: %+v", p.Approved)
		}
	}
}

func TestUnapproveUnknownProcess(t *testing.T) {
	e := New(testConfig())
	if err := e.Unapprove("ghost", []string{"read"}); err == nil {
		t.Fatal("onaysız süreç için hata bekleniyordu")
	}
}
