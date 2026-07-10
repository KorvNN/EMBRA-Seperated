// internal/hardening/scanner.go
//
// Hardening Scanner — sistemin güvenlik sıkılaştırma durumunu pasif olarak
// denetler. Hiçbir şeyi değiştirmez; yalnızca rapor üretir.
//
//  1. SUID/SGID dosyaları       (find / -perm -4000 / -2000)
//  2. SSH konfigürasyonu        (/etc/ssh/sshd_config analizi)
//  3. Dinlenen TCP portları     (ss -tlnp)
//
// Tarama maliyetli olduğundan (özellikle find), sonuç önbelleğe alınır ve
// arka planda periyodik olarak yenilenir; HTTP handler önbelleği okur.
package hardening

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Durum sabitleri.
const (
	StatusOK       = "ok"
	StatusWarning  = "warning"
	StatusCritical = "critical"
)

// Report, tek bir tarama turunun tüm bulgularını taşır.
type Report struct {
	GeneratedAt time.Time  `json:"generated_at"`
	Errors      []string   `json:"errors,omitempty"`
	SUID        []SuidFile `json:"suid_sgid"`
	SSH         SSHReport  `json:"ssh"`
	Ports       []OpenPort `json:"open_ports"`
	Summary     Summary    `json:"summary"`
}

// Summary, arayüzde özet rozetleri için sayımlar.
type Summary struct {
	SuidTotal      int `json:"suid_total"`
	SuidSuspicious int `json:"suid_suspicious"`
	SSHIssues      int `json:"ssh_issues"`
	ExposedPorts   int `json:"exposed_ports"`
}

// SuidFile, bir SUID/SGID dosyası.
type SuidFile struct {
	Path       string `json:"path"`
	Mode       string `json:"mode"`
	Owner      string `json:"owner"`
	SUID       bool   `json:"suid"`
	SGID       bool   `json:"sgid"`
	Suspicious bool   `json:"suspicious"` // bilinen güvenli listede değil
}

// SSHReport, sshd_config analizinin çıktısı.
type SSHReport struct {
	ConfigPath string       `json:"config_path"`
	Exists     bool         `json:"exists"`
	Findings   []SSHFinding `json:"findings"`
}

// SSHFinding, tek bir SSH ayar bulgusu.
type SSHFinding struct {
	Key            string `json:"key"`
	Value          string `json:"value"`
	Status         string `json:"status"`
	Recommendation string `json:"recommendation"`
}

// OpenPort, dinlenen bir TCP portu.
type OpenPort struct {
	Proto     string `json:"proto"`
	LocalAddr string `json:"local_addr"`
	Port      string `json:"port"`
	Process   string `json:"process"`
	Exposed   bool   `json:"exposed"` // 0.0.0.0 / :: üzerinde dinliyor (dışarı açık)
}

// knownSUID, normalde SUID/SGID olması beklenen yaygın binary'ler.
// Bu listede OLMAYANLAR "suspicious" (incelenecek) işaretlenir — kesin
// zararlı demek değildir, gözden geçirilmeli demektir.
var knownSUID = map[string]struct{}{
	// Çekirdek araçlar
	"sudo": {}, "su": {}, "passwd": {}, "mount": {}, "umount": {},
	"ping": {}, "chsh": {}, "chfn": {}, "newgrp": {}, "gpasswd": {},
	"pkexec": {}, "fusermount": {}, "fusermount3": {}, "ssh-agent": {},
	"crontab": {}, "at": {}, "dbus-daemon-launch-helper": {}, "unix_chkpwd": {},
	"polkit-agent-helper-1": {}, "write": {}, "wall": {}, "expiry": {},
	"sg": {}, "chage": {},
	// SSH / kimlik
	"ssh-keysign": {}, "pam_extrausers_chkpwd": {},
	// X / masaüstü
	"Xorg.wrap": {}, "camel-lock-helper-1.2": {}, "vmware-user-suid-wrapper": {},
	// Ağ / posta / depolama
	"pppd": {}, "mount.nfs": {}, "mount.cifs": {}, "ntfs-3g": {},
	"postdrop": {}, "postqueue": {}, "dotlockfile": {}, "dmcrypt-get-device": {},
	"exim4": {}, "utempter": {},
	// Snap / container sandbox
	"snap-confine": {}, "bwrap": {}, "suexec": {},
}

// Scanner, önbelleğe alınmış raporu ve yenileme döngüsünü yönetir.
type Scanner struct {
	timeout time.Duration
	scanMu  sync.Mutex // aynı anda yalnız bir pahalı sistem taraması
	mu      sync.RWMutex
	latest  Report
}

// New, varsayılan tarama zaman aşımıyla bir Scanner oluşturur.
func New() *Scanner {
	return &Scanner{timeout: 60 * time.Second}
}

// Start, raporu hemen üretir ve sonra interval'da yenileyen bir goroutine
// başlatır. stop kapatıldığında durur (nil → süresiz).
func (s *Scanner) Start(interval time.Duration, stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		s.Refresh()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				s.Refresh()
			}
		}
	}()
}

// Report, en son üretilen raporu döndürür (thread-safe).
func (s *Scanner) Report() Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.latest
}

// Refresh, tüm taramaları çalıştırır, raporu üretip önbelleğe alır ve döndürür.
func (s *Scanner) Refresh() Report {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	return s.refreshLocked()
}

// RefreshIfStale, yakın zamanda tamamlanmış rapor varsa onu döndürür; aksi
// halde tek bir yeni tarama çalıştırır. Kilidi aldıktan sonra cache tekrar
// kontrol edilir, böylece eşzamanlı HTTP istekleri peş peşe find başlatmaz.
func (s *Scanner) RefreshIfStale(minAge time.Duration) Report {
	if rep, ok := s.recent(minAge); ok {
		return rep
	}
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	if rep, ok := s.recent(minAge); ok {
		return rep
	}
	return s.refreshLocked()
}

func (s *Scanner) recent(minAge time.Duration) (Report, bool) {
	s.mu.RLock()
	rep := s.latest
	s.mu.RUnlock()
	return rep, !rep.GeneratedAt.IsZero() && time.Since(rep.GeneratedAt) < minAge
}

// refreshLocked, scanMu tutulurken gerçek sistem taramasını yapar.
func (s *Scanner) refreshLocked() Report {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	var rep Report
	rep.GeneratedAt = time.Now()

	suid, err := scanSUID(ctx)
	if err != nil {
		rep.Errors = append(rep.Errors, "SUID/SGID taraması: "+err.Error())
	}
	rep.SUID = suid

	rep.SSH = scanSSH()

	ports, err := scanPorts(ctx)
	if err != nil {
		rep.Errors = append(rep.Errors, "port taraması: "+err.Error())
	}
	rep.Ports = ports

	rep.Summary = summarize(rep)

	s.mu.Lock()
	s.latest = rep
	s.mu.Unlock()
	return rep
}

func summarize(rep Report) Summary {
	var sum Summary
	sum.SuidTotal = len(rep.SUID)
	for _, f := range rep.SUID {
		if f.Suspicious {
			sum.SuidSuspicious++
		}
	}
	for _, f := range rep.SSH.Findings {
		if f.Status != StatusOK {
			sum.SSHIssues++
		}
	}
	for _, p := range rep.Ports {
		if p.Exposed {
			sum.ExposedPorts++
		}
	}
	return sum
}

// ---------- 1) SUID / SGID ----------

func scanSUID(ctx context.Context) ([]SuidFile, error) {
	// Sanal dosya sistemlerini atla; SUID veya SGID bitli normal dosyaları
	// tek bir find ile, dosya başına stat yapmadan (-printf) listele.
	args := []string{
		"/",
		"(", "-path", "/proc", "-o", "-path", "/sys", "-o", "-path", "/dev", "-o", "-path", "/run", ")",
		"-prune", "-o",
		"-type", "f",
		"(", "-perm", "-4000", "-o", "-perm", "-2000", ")",
		"-printf", `%M %u %p\n`,
	}
	out, err := exec.CommandContext(ctx, "find", args...).Output()
	if err != nil {
		// find izin reddi nedeniyle 1 dönebilir ama yine de çıktı verir.
		if len(out) == 0 {
			return nil, err
		}
	}

	return parseSUIDOutput(out)
}

// parseSUIDOutput, GNU find -printf çıktısını SUID/SGID bulgularına çevirir.
// Sistem komutundan ayrıdır; bozuk/kesik satırlar güvenle atlanır.
func parseSUIDOutput(out []byte) ([]SuidFile, error) {
	var files []SuidFile
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 {
			continue
		}
		mode, owner, path := parts[0], parts[1], parts[2]
		suid := len(mode) > 3 && (mode[3] == 's' || mode[3] == 'S')
		sgid := len(mode) > 6 && (mode[6] == 's' || mode[6] == 'S')
		_, known := knownSUID[filepath.Base(path)]
		files = append(files, SuidFile{
			Path:       path,
			Mode:       mode,
			Owner:      owner,
			SUID:       suid,
			SGID:       sgid,
			Suspicious: !known,
		})
	}
	return files, sc.Err()
}

// ---------- 2) SSH konfigürasyonu ----------

const sshdConfigPath = "/etc/ssh/sshd_config"

func scanSSH() SSHReport {
	rep := SSHReport{ConfigPath: sshdConfigPath}
	data, err := os.ReadFile(sshdConfigPath)
	if err != nil {
		rep.Exists = false
		return rep
	}
	rep.Exists = true
	rep.Findings = evaluateSSH(parseSSHValues(data))
	return rep
}

// parseSSHValues, sshd_config'in global, yorumsuz direktiflerini anahtar/değer
// tablosuna çevirir. Tam etkin yapılandırma (Include/Match) Faz 4'te sshd -T
// üzerinden ele alınacaktır.
func parseSSHValues(data []byte) map[string]string {
	values := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		values[strings.ToLower(fields[0])] = strings.ToLower(fields[1])
	}
	return values
}

func evaluateSSH(values map[string]string) []SSHFinding {
	return []SSHFinding{
		evalSSH(values, "PermitRootLogin", "prohibit-password", func(v string) string {
			switch v {
			case "yes":
				return StatusCritical
			case "no", "prohibit-password", "without-password":
				return StatusOK
			default:
				return StatusWarning
			}
		}, "Root ile doğrudan giriş kapatılmalı (no veya prohibit-password)."),

		evalSSH(values, "PasswordAuthentication", "yes", func(v string) string {
			if v == "no" {
				return StatusOK
			}
			return StatusWarning
		}, "Mümkünse parola yerine SSH anahtarı kullanın (PasswordAuthentication no)."),

		evalSSH(values, "PermitEmptyPasswords", "no", func(v string) string {
			if v == "yes" {
				return StatusCritical
			}
			return StatusOK
		}, "Boş parolalı girişe asla izin verilmemeli."),

		evalSSH(values, "X11Forwarding", "no", func(v string) string {
			if v == "yes" {
				return StatusWarning
			}
			return StatusOK
		}, "Gerekmiyorsa X11 yönlendirmeyi kapatın."),

		evalSSH(values, "MaxAuthTries", "6", func(v string) string {
			if n, err := strconv.Atoi(v); err == nil && n > 6 {
				return StatusWarning
			}
			return StatusOK
		}, "Brute-force riskini azaltmak için MaxAuthTries değerini düşük tutun (<=6)."),
	}
}

// evalSSH, bir direktifin etkin değerini bulur (yoksa varsayılanı kullanır)
// ve durumunu hesaplar.
func evalSSH(values map[string]string, key, def string, classify func(string) string, rec string) SSHFinding {
	v, ok := values[strings.ToLower(key)]
	if !ok {
		v = def // ayar yoksa SSH varsayılanı geçerli
	}
	status := classify(v)
	f := SSHFinding{Key: key, Value: v, Status: status}
	if status != StatusOK {
		f.Recommendation = rec
	}
	if !ok {
		f.Value = v + " (varsayılan, ayar yok)"
	}
	return f
}

// ---------- 3) Dinlenen portlar ----------

func scanPorts(ctx context.Context) ([]OpenPort, error) {
	out, err := exec.CommandContext(ctx, "ss", "-tlnp").Output()
	if err != nil {
		if len(out) == 0 {
			return nil, err
		}
	}

	return parsePortsOutput(out)
}

// parsePortsOutput, `ss -tlnp` çıktısını dinleyen port kayıtlarına çevirir.
func parsePortsOutput(out []byte) ([]OpenPort, error) {
	var ports []OpenPort
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first { // başlık satırı
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		local := fields[3]
		host, port := splitHostPort(local)
		proc := ""
		if len(fields) >= 6 {
			proc = strings.Join(fields[5:], " ")
		} else if len(fields) == 5 {
			proc = fields[4]
		}
		ports = append(ports, OpenPort{
			Proto:     "tcp",
			LocalAddr: host,
			Port:      port,
			Process:   extractProcess(proc),
			Exposed:   isExposed(host),
		})
	}
	return ports, sc.Err()
}

func splitHostPort(s string) (host, port string) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

func isExposed(host string) bool {
	switch host {
	case "0.0.0.0", "*", "::", "[::]":
		return true
	}
	return false
}

// extractProcess, ss'in users:(("nginx",pid=1234,fd=6)) biçimindeki çıktısından
// okunabilir bir özet üretir; ayrıştıramazsa ham metni döndürür.
func extractProcess(raw string) string {
	if raw == "" {
		return ""
	}
	raw = strings.TrimPrefix(raw, "users:((")
	raw = strings.TrimSuffix(raw, "))")
	return raw
}
