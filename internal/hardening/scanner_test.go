package hardening

import (
	"testing"
	"time"
)

func TestParseSUIDOutput(t *testing.T) {
	out := []byte("-rwsr-xr-x root /usr/bin/sudo\n" +
		"-rwxr-sr-x root /opt/custom-helper\n" +
		"bozuk-satir\n")
	files, err := parseSUIDOutput(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("2 geçerli kayıt bekleniyordu: %+v", files)
	}
	if !files[0].SUID || files[0].SGID || files[0].Suspicious {
		t.Fatalf("sudo sınıflandırması hatalı: %+v", files[0])
	}
	if files[1].SUID || !files[1].SGID || !files[1].Suspicious {
		t.Fatalf("özel SGID sınıflandırması hatalı: %+v", files[1])
	}
}

func TestParseSSHValuesAndEvaluate(t *testing.T) {
	data := []byte(`# yorum
PermitRootLogin yes
PasswordAuthentication no
PermitEmptyPasswords yes
X11Forwarding no
MaxAuthTries 9
`)
	values := parseSSHValues(data)
	if values["permitrootlogin"] != "yes" || values["passwordauthentication"] != "no" {
		t.Fatalf("SSH direktifleri ayrıştırılmadı: %+v", values)
	}

	findings := evaluateSSH(values)
	byKey := make(map[string]SSHFinding, len(findings))
	for _, f := range findings {
		byKey[f.Key] = f
	}
	if byKey["PermitRootLogin"].Status != StatusCritical ||
		byKey["PasswordAuthentication"].Status != StatusOK ||
		byKey["PermitEmptyPasswords"].Status != StatusCritical ||
		byKey["MaxAuthTries"].Status != StatusWarning {
		t.Fatalf("SSH sınıflandırması hatalı: %+v", byKey)
	}
}

func TestEvaluateSSHUsesDocumentedDefaults(t *testing.T) {
	findings := evaluateSSH(map[string]string{})
	if len(findings) != 5 {
		t.Fatalf("5 SSH kontrolü bekleniyordu: %d", len(findings))
	}
	for _, f := range findings {
		if f.Value == "" {
			t.Fatalf("varsayılan değer gösterilmeli: %+v", f)
		}
	}
}

func TestParsePortsOutput(t *testing.T) {
	out := []byte("State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		`LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("embra",pid=42,fd=7))` + "\n" +
		`LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=10,fd=3))` + "\n" +
		`LISTEN 0 128 [::]:443 [::]:* users:(("nginx",pid=20,fd=5))` + "\n")
	ports, err := parsePortsOutput(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 3 {
		t.Fatalf("3 port bekleniyordu: %+v", ports)
	}
	if ports[0].LocalAddr != "0.0.0.0" || ports[0].Port != "8080" || !ports[0].Exposed || ports[0].Process == "" {
		t.Fatalf("IPv4 exposed port hatalı: %+v", ports[0])
	}
	if ports[1].Exposed {
		t.Fatalf("loopback exposed olmamalı: %+v", ports[1])
	}
	if ports[2].LocalAddr != "[::]" || !ports[2].Exposed {
		t.Fatalf("IPv6 wildcard exposed olmalı: %+v", ports[2])
	}
}

func TestPortHelpers(t *testing.T) {
	tests := []struct {
		input, host, port string
	}{
		{"127.0.0.1:22", "127.0.0.1", "22"},
		{"[::]:443", "[::]", "443"},
		{"missing", "missing", ""},
	}
	for _, tt := range tests {
		host, port := splitHostPort(tt.input)
		if host != tt.host || port != tt.port {
			t.Errorf("splitHostPort(%q) = %q,%q", tt.input, host, port)
		}
	}
	if !isExposed("*") || isExposed("127.0.0.1") {
		t.Fatal("exposed adres sınıflandırması hatalı")
	}
	if got := extractProcess(`users:(("nginx",pid=12,fd=5))`); got != `"nginx",pid=12,fd=5` {
		t.Fatalf("process ayrıştırması hatalı: %q", got)
	}
}

func TestSummarize(t *testing.T) {
	rep := Report{
		SUID: []SuidFile{{Suspicious: false}, {Suspicious: true}},
		SSH: SSHReport{Findings: []SSHFinding{
			{Status: StatusOK}, {Status: StatusWarning}, {Status: StatusCritical},
		}},
		Ports: []OpenPort{{Exposed: true}, {Exposed: false}},
	}
	got := summarize(rep)
	if got.SuidTotal != 2 || got.SuidSuspicious != 1 || got.SSHIssues != 2 || got.ExposedPorts != 1 {
		t.Fatalf("özet hatalı: %+v", got)
	}
}

func TestScannerReportReturnsSnapshot(t *testing.T) {
	s := &Scanner{latest: Report{GeneratedAt: time.Unix(123, 0), Summary: Summary{SSHIssues: 2}}}
	rep := s.Report()
	if rep.GeneratedAt.Unix() != 123 || rep.Summary.SSHIssues != 2 {
		t.Fatalf("önbellek raporu hatalı: %+v", rep)
	}
}

func TestRefreshIfStaleUsesRecentCache(t *testing.T) {
	want := Report{GeneratedAt: time.Now(), Summary: Summary{ExposedPorts: 3}}
	// timeout=0 yeni tarama yapılırsa üretilen rapor değişir; yakın cache
	// doğrudan dönmelidir.
	s := &Scanner{timeout: 0, latest: want}
	got := s.RefreshIfStale(time.Minute)
	if !got.GeneratedAt.Equal(want.GeneratedAt) || got.Summary.ExposedPorts != 3 {
		t.Fatalf("yakın cache yerine tarama çalıştı: got=%+v want=%+v", got, want)
	}
}
