package rules

import "testing"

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
	alerts := e.checkProfile(ProcessProfile{PID: 1, Name: "nginx", Syscalls: syscallSet("read", "execve")})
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
	alerts := e.Evaluate([]ProcessProfile{{PID: 100, Name: "myapp", Syscalls: syscallSet("read", "write", "execve")}})
	a := findAlert(alerts, SourceBaseline, "myapp")
	if a == nil {
		t.Fatalf("baseline sapma alarmı bekleniyordu: %+v", alerts)
	}
	if len(a.Syscalls) != 1 || a.Syscalls[0] != "execve" {
		t.Fatalf("sapma execve olmalı: %+v", a.Syscalls)
	}
}

func TestPoisonedBaselineRejected(t *testing.T) {
	e := New(testConfig())
	// Öğrenme anında nginx zaten yasaklı execve kullanıyor → baseline'a alınmamalı.
	e.Evaluate([]ProcessProfile{{PID: 1, Name: "nginx", Syscalls: syscallSet("read", "execve")}})
	if _, ok := e.baseline["nginx"]; ok {
		t.Fatal("zehirli nginx profili baseline'a alınmamalıydı")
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
