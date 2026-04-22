// Package sysinfo, çalıştığı makinenin canlı kaynak kullanımını (CPU/RAM)
// ve statik donanım/OS künyesini /proc üzerinden okur. Harici bağımlılık
// yok — hepsi kernel'in sunduğu dosyalardan türetilir.
package sysinfo

import (
	"bufio"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Specs, oturum boyunca değişmeyen statik künye (bir kez okunur).
type Specs struct {
	Hostname   string `json:"hostname"`
	Kernel     string `json:"kernel"`      // uname -r
	Arch       string `json:"arch"`        // amd64, arm64…
	CPUModel   string `json:"cpu_model"`   // /proc/cpuinfo model name
	CPUCores   int    `json:"cpu_cores"`   // mantıksal çekirdek sayısı
	MemTotalKB uint64 `json:"mem_total_kb"`
	OS         string `json:"os"`          // /etc/os-release PRETTY_NAME
}

// Metrics, her istekte yeniden hesaplanan anlık kullanım.
type Metrics struct {
	CPUPercent  float64 `json:"cpu_percent"` // tüm çekirdekler toplamı, 0-100
	CPUTempC    float64 `json:"cpu_temp_c"`  // paket sıcaklığı (°C), 0 = okunamadı
	CPUFreqMHz  float64 `json:"cpu_freq_mhz"`
	MemUsedKB   uint64  `json:"mem_used_kb"`
	MemTotalKB  uint64  `json:"mem_total_kb"`
	MemPercent  float64 `json:"mem_percent"`
	SwapUsedKB  uint64  `json:"swap_used_kb"`
	SwapTotalKB uint64  `json:"swap_total_kb"`
	Load1        float64 `json:"load1"`
	Load5        float64 `json:"load5"`
	Load15       float64 `json:"load15"`
	ProcsRunning uint64  `json:"procs_running"` // koşan (R durumundaki) süreç
	ProcsTotal   uint64  `json:"procs_total"`   // toplam görev (thread dahil)
	UptimeSec    uint64  `json:"uptime_sec"`
	GPUs         []GPU   `json:"gpus"`
}

// Report, tek uçtan sunulan birleşik yanıt.
type Report struct {
	Specs   Specs   `json:"specs"`
	Metrics Metrics `json:"metrics"`
}

// cpuTimes, /proc/stat'ın toplam "cpu" satırının okunuşudur.
type cpuTimes struct {
	total uint64
	idle  uint64 // idle + iowait
}

var (
	specsOnce sync.Once
	specs     Specs

	cpuMu   sync.Mutex
	prevCPU cpuTimes
)

// Collect, statik künye + anlık metrikleri döner. İlk CPU örneklemesi
// için delta gerektiğinden ilk çağrı 0 civarı bir yüzde verebilir; sonraki
// çağrılar son okuma ile arasındaki farkı kullanır.
func Collect() Report {
	specsOnce.Do(loadSpecs)
	return Report{Specs: specs, Metrics: collectMetrics()}
}

func loadSpecs() {
	specs.Arch = runtime.GOARCH
	specs.CPUCores = runtime.NumCPU()
	if h, err := os.Hostname(); err == nil {
		specs.Hostname = h
	}
	specs.Kernel = readFirstLine("/proc/sys/kernel/osrelease")
	specs.CPUModel = cpuModel()
	specs.OS = osPrettyName()
	if mem := readMeminfo(); mem != nil {
		specs.MemTotalKB = mem["MemTotal"]
	}
}

func collectMetrics() Metrics {
	var m Metrics

	mem := readMeminfo()
	if mem != nil {
		total := mem["MemTotal"]
		avail := mem["MemAvailable"]
		m.MemTotalKB = total
		if total >= avail {
			m.MemUsedKB = total - avail
		}
		if total > 0 {
			m.MemPercent = round1(float64(m.MemUsedKB) / float64(total) * 100)
		}
		m.SwapTotalKB = mem["SwapTotal"]
		if st := mem["SwapTotal"]; st >= mem["SwapFree"] {
			m.SwapUsedKB = st - mem["SwapFree"]
		}
	}

	m.CPUPercent = cpuPercent()
	th := cpuTherm()
	m.CPUTempC, m.CPUFreqMHz = th.TempC, th.FreqMHz
	m.Load1, m.Load5, m.Load15, m.ProcsRunning, m.ProcsTotal = parseLoadavg(readFirstLine("/proc/loadavg"))
	m.UptimeSec = uptime()
	m.GPUs = gpus()
	return m
}

// cpuPercent, /proc/stat toplam CPU satırından iki okuma arası aktif zaman
// oranını hesaplar. İlk çağrıda önceki örnek yoksa 0 döner.
func cpuPercent() float64 {
	cur, ok := readCPUTimes()
	if !ok {
		return 0
	}
	cpuMu.Lock()
	prev := prevCPU
	prevCPU = cur
	cpuMu.Unlock()

	if prev.total == 0 || cur.total <= prev.total {
		return 0
	}
	dTotal := float64(cur.total - prev.total)
	dIdle := float64(cur.idle - prev.idle)
	usage := (dTotal - dIdle) / dTotal * 100
	if usage < 0 {
		usage = 0
	} else if usage > 100 {
		usage = 100
	}
	return round1(usage)
}

func readCPUTimes() (cpuTimes, bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	defer f.Close()
	return parseCPUTimes(f)
}

// parseCPUTimes, /proc/stat içeriğinden toplam "cpu" satırını çıkarır.
func parseCPUTimes(r io.Reader) (cpuTimes, bool) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:] // user nice system idle iowait irq softirq steal…
		var t cpuTimes
		for i, f := range fields {
			v, _ := strconv.ParseUint(f, 10, 64)
			t.total += v
			if i == 3 || i == 4 { // idle + iowait
				t.idle += v
			}
		}
		return t, true
	}
	return cpuTimes{}, false
}

// readMeminfo, /proc/meminfo'yu anahtar→KB haritasına çevirir.
func readMeminfo() map[string]uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseMeminfo(f)
}

func parseMeminfo(r io.Reader) map[string]uint64 {
	out := make(map[string]uint64, 8)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		v, _ := strconv.ParseUint(fields[0], 10, 64)
		out[key] = v
	}
	return out
}

// parseLoadavg, /proc/loadavg satırını ayrıştırır. 4. alan "koşan/toplam"
// biçimindedir (ör. "2/1738"), 5. alan son pid'dir (kullanılmaz).
func parseLoadavg(line string) (l1, l5, l15 float64, running, total uint64) {
	fields := strings.Fields(line)
	if len(fields) >= 3 {
		l1, _ = strconv.ParseFloat(fields[0], 64)
		l5, _ = strconv.ParseFloat(fields[1], 64)
		l15, _ = strconv.ParseFloat(fields[2], 64)
	}
	if len(fields) >= 4 {
		if run, tot, ok := strings.Cut(fields[3], "/"); ok {
			running, _ = strconv.ParseUint(run, 10, 64)
			total, _ = strconv.ParseUint(tot, 10, 64)
		}
	}
	return
}

func uptime() uint64 {
	fields := strings.Fields(readFirstLine("/proc/uptime"))
	if len(fields) == 0 {
		return 0
	}
	sec, _ := strconv.ParseFloat(fields[0], 64)
	return uint64(sec)
}

func cpuModel() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseCPUModel(f)
}

func parseCPUModel(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		// x86: "model name", ARM: "Hardware" / "Model" fallback
		if key, val, ok := strings.Cut(line, ":"); ok {
			k := strings.TrimSpace(key)
			if k == "model name" || k == "Hardware" || k == "Model" {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}

func osPrettyName() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseOSPretty(f)
}

func parseOSPretty(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

func readFirstLine(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if i := strings.IndexByte(string(data), '\n'); i >= 0 {
		return string(data[:i])
	}
	return strings.TrimRight(string(data), "\n")
}

func round1(f float64) float64 {
	return float64(int64(f*10+0.5)) / 10
}

// FmtUptime, saniyeyi "3g 4s 12d" gibi kısa biçime çevirir (UI kolaylığı).
func FmtUptime(sec uint64) string {
	d := time.Duration(sec) * time.Second
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	var b strings.Builder
	if days > 0 {
		b.WriteString(strconv.Itoa(days) + "g ")
	}
	if days > 0 || hours > 0 {
		b.WriteString(strconv.Itoa(hours) + "s ")
	}
	b.WriteString(strconv.Itoa(mins) + "d")
	return b.String()
}
