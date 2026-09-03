package rules

import (
	"testing"

	"embra/internal/event"
)

func testConfig() *Config {
	return &Config{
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

func syscallSetExec(names ...string) map[string]uint64 {
	m := syscallSet(names...)
	if _, ok := m["execve"]; ok {
		m["execve"] = 2
	}
	return m
}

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
	alerts := e.checkProfile(ProcessProfile{PID: 1, Name: "nginx", Syscalls: syscallSetExec("read", "execve")})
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
	if alerts := e.checkProfile(ProcessProfile{PID: 2, Name: "nginx", Syscalls: syscallSet("read", "execve")}); len(alerts) != 0 {
		t.Fatalf("başlangıç execve'si alarm üretmemeliydi: %+v", alerts)
	}
	cfg := testConfig()
	cfg.Lolbins = append(cfg.Lolbins, Lolbin{Name: "curl", Combinations: []Combination{
		{Syscalls: []string{"connect", "execve"}, Description: "Download and execute", Severity: "critical"},
	}})
	e2 := New(cfg)
	if alerts := e2.checkLolbins(ProcessProfile{PID: 3, Name: "curl", Syscalls: syscallSet("connect", "execve")}); len(alerts) != 0 {
		t.Fatalf("sıradan curl LOLBin alarmı üretmemeliydi: %+v", alerts)
	}
	if alerts := e2.checkLolbins(ProcessProfile{PID: 4, Name: "curl", Syscalls: syscallSetExec("connect", "execve")}); len(alerts) != 1 {
		t.Fatalf("gerçek exec'li curl alarm üretmeliydi: %+v", alerts)
	}
}

func TestProfileClean(t *testing.T) {
	e := New(testConfig())
	if alerts := e.checkProfile(ProcessProfile{PID: 1, Name: "nginx", Syscalls: syscallSet("read", "write", "accept")}); len(alerts) != 0 {
		t.Fatalf("temiz profil için alarm beklenmiyordu: %+v", alerts)
	}
}

func TestLolbinCombination(t *testing.T) {
	e := New(testConfig())
	alerts := e.checkLolbins(ProcessProfile{PID: 7, Name: "bash", Syscalls: syscallSet("socket", "connect", "read")})
	if len(alerts) != 1 || alerts[0].Severity != "critical" {
		t.Fatalf("critical LOLBin alarmı bekleniyordu: %+v", alerts)
	}
	if alerts := e.checkLolbins(ProcessProfile{PID: 8, Name: "bash", Syscalls: syscallSet("socket")}); len(alerts) != 0 {
		t.Fatalf("eksik kombinasyon alarm üretmemeli: %+v", alerts)
	}
}

func TestEvaluatePublishesOnlyFreshStaticAlerts(t *testing.T) {
	e := New(testConfig())
	var published []*event.Event
	e.SetPublisher(func(ev *event.Event) { published = append(published, ev) })
	procs := []ProcessProfile{
		{PID: 1, Name: "nginx", Syscalls: syscallSetExec("read", "execve")},
		{PID: 7, Name: "bash", Syscalls: syscallSet("socket", "connect")},
		{PID: 100, Name: "ordinary", Syscalls: syscallSet("read", "write", "mount")},
	}
	alerts := e.Evaluate(procs)
	if len(alerts) != 2 || len(published) != 2 {
		t.Fatalf("yalnız statik/LOLBin yayınlanmalıydı: alerts=%+v published=%+v", alerts, published)
	}
	if findAlert(alerts, SourceProfile, "nginx") == nil || findAlert(alerts, SourceLolbin, "bash") == nil {
		t.Fatalf("beklenen statik alarmlar eksik: %+v", alerts)
	}
	e.Evaluate(procs)
	if len(published) != 2 {
		t.Fatalf("süren alarm yeniden yayınlanmamalıydı: %+v", published)
	}
}

func TestNilConfigIsEmptyRuleSet(t *testing.T) {
	e := New(nil)
	if alerts := e.Evaluate([]ProcessProfile{{PID: 1, Name: "ordinary", Syscalls: syscallSet("read", "write")}}); len(alerts) != 0 {
		t.Fatalf("boş config alarm üretmemeliydi: %+v", alerts)
	}
}
