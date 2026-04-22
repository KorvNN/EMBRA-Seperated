package sysinfo

import (
	"strings"
	"testing"
)

func TestParseMeminfo(t *testing.T) {
	const raw = `MemTotal:       32791612 kB
MemFree:         1234000 kB
MemAvailable:   20481000 kB
SwapTotal:       8388604 kB
SwapFree:        8000000 kB
Buffers:          512000 kB
`
	m := parseMeminfo(strings.NewReader(raw))
	if m["MemTotal"] != 32791612 {
		t.Errorf("MemTotal = %d", m["MemTotal"])
	}
	if m["MemAvailable"] != 20481000 {
		t.Errorf("MemAvailable = %d", m["MemAvailable"])
	}
	if m["SwapTotal"] != 8388604 || m["SwapFree"] != 8000000 {
		t.Errorf("swap yanlış: %d/%d", m["SwapTotal"], m["SwapFree"])
	}
}

func TestParseMeminfoGarbage(t *testing.T) {
	// Bozuk/eksik satırlar sessizce atlanmalı, panik olmamalı.
	m := parseMeminfo(strings.NewReader("bozuk satır\nMemTotal:\n\nOK: 5 kB\n"))
	if m["OK"] != 5 {
		t.Errorf("OK = %d", m["OK"])
	}
	if _, ok := m["MemTotal"]; ok {
		t.Error("değersiz MemTotal haritaya girmemeliydi")
	}
}

func TestParseCPUTimes(t *testing.T) {
	// user nice system idle iowait irq softirq steal
	const raw = `cpu  100 20 80 700 100 0 0 0
cpu0 50 10 40 350 50 0 0 0
intr 12345
`
	t0, ok := parseCPUTimes(strings.NewReader(raw))
	if !ok {
		t.Fatal("toplam cpu satırı bulunamadı")
	}
	// total = 100+20+80+700+100 = 1000, idle = idle(700)+iowait(100) = 800
	if t0.total != 1000 || t0.idle != 800 {
		t.Errorf("total/idle = %d/%d, beklenen 1000/800", t0.total, t0.idle)
	}
}

func TestParseCPUTimesMissing(t *testing.T) {
	if _, ok := parseCPUTimes(strings.NewReader("intr 5\nctxt 9\n")); ok {
		t.Error("cpu satırı yokken ok=true dönmemeliydi")
	}
}

func TestParseLoadavg(t *testing.T) {
	l1, l5, l15, run, tot := parseLoadavg("0.52 0.58 0.59 3/1738 691234")
	if l1 != 0.52 || l5 != 0.58 || l15 != 0.59 {
		t.Errorf("yükler yanlış: %v %v %v", l1, l5, l15)
	}
	if run != 3 || tot != 1738 {
		t.Errorf("süreç sayısı yanlış: %d/%d, beklenen 3/1738", run, tot)
	}
}

func TestParseLoadavgShort(t *testing.T) {
	// 4. alan yoksa süreç sayıları 0 kalmalı, yükler yine okunmalı.
	l1, _, _, run, tot := parseLoadavg("1.00 2.00 3.00")
	if l1 != 1.0 {
		t.Errorf("l1 = %v", l1)
	}
	if run != 0 || tot != 0 {
		t.Errorf("eksik alanda süreç sayıları 0 olmalı: %d/%d", run, tot)
	}
}

func TestParseCPUModel(t *testing.T) {
	const raw = `processor	: 0
vendor_id	: AuthenticAMD
model name	: AMD Ryzen 7 7840HS w/ Radeon 780M Graphics
`
	if got := parseCPUModel(strings.NewReader(raw)); got != "AMD Ryzen 7 7840HS w/ Radeon 780M Graphics" {
		t.Errorf("cpu modeli yanlış: %q", got)
	}
}

func TestParseCPUModelARMFallback(t *testing.T) {
	// x86 "model name" yoksa ARM "Model" alanına düşülür.
	const raw = "processor\t: 0\nModel\t: Raspberry Pi 4 Model B\n"
	if got := parseCPUModel(strings.NewReader(raw)); got != "Raspberry Pi 4 Model B" {
		t.Errorf("ARM fallback yanlış: %q", got)
	}
}

func TestParseModelNotFound(t *testing.T) {
	if got := parseCPUModel(strings.NewReader("processor\t: 0\nflags\t: fpu\n")); got != "" {
		t.Errorf("model yokken boş dönmeliydi: %q", got)
	}
	if got := parseOSPretty(strings.NewReader("NAME=\"X\"\nID=x\n")); got != "" {
		t.Errorf("PRETTY_NAME yokken boş dönmeliydi: %q", got)
	}
}

// TestCollectLive, gerçek /proc'a karşı uçtan uca künye + metrik toplamanın
// mantıklı değerler ürettiğini doğrular (test Linux host'unda koşar).
func TestCollectLive(t *testing.T) {
	r := Collect()
	if r.Specs.CPUCores <= 0 {
		t.Errorf("çekirdek sayısı > 0 olmalı: %d", r.Specs.CPUCores)
	}
	if r.Specs.Hostname == "" {
		t.Error("hostname boş")
	}
	if r.Specs.MemTotalKB == 0 || r.Metrics.MemTotalKB == 0 {
		t.Errorf("toplam bellek 0: specs=%d metrics=%d", r.Specs.MemTotalKB, r.Metrics.MemTotalKB)
	}
	if r.Metrics.MemPercent < 0 || r.Metrics.MemPercent > 100 {
		t.Errorf("bellek yüzdesi aralık dışı: %v", r.Metrics.MemPercent)
	}
	if r.Metrics.CPUPercent < 0 || r.Metrics.CPUPercent > 100 {
		t.Errorf("cpu yüzdesi aralık dışı: %v", r.Metrics.CPUPercent)
	}
	if r.Metrics.ProcsTotal == 0 {
		t.Error("toplam süreç sayısı 0 — /proc/loadavg okunamadı mı?")
	}
}

func TestParseOSPretty(t *testing.T) {
	const raw = `NAME="CachyOS"
PRETTY_NAME="CachyOS Linux"
ID=cachyos
`
	if got := parseOSPretty(strings.NewReader(raw)); got != "CachyOS Linux" {
		t.Errorf("PRETTY_NAME yanlış: %q", got)
	}
}

func TestRound1(t *testing.T) {
	cases := []struct {
		in   float64
		want float64
	}{
		{0, 0},
		{12.34, 12.3},
		{12.35, 12.4}, // yukarı yuvarlama
		{99.96, 100},
		{0.04, 0},
	}
	for _, c := range cases {
		if got := round1(c.in); got != c.want {
			t.Errorf("round1(%v) = %v, beklenen %v", c.in, got, c.want)
		}
	}
}

func TestFmtUptime(t *testing.T) {
	cases := []struct {
		sec  uint64
		want string
	}{
		{0, "0d"},
		{59, "0d"},
		{60, "1d"},
		{3600, "1s 0d"},
		{3 * 86400, "3g 0s 0d"},
		{3*86400 + 4*3600 + 12*60, "3g 4s 12d"},
	}
	for _, c := range cases {
		if got := FmtUptime(c.sec); got != c.want {
			t.Errorf("FmtUptime(%d) = %q, beklenen %q", c.sec, got, c.want)
		}
	}
}
