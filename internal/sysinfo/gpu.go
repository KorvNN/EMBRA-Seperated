package sysinfo

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GPU, tek bir ekran kartının anlık durumu. AMD kartları sysfs'ten,
// NVIDIA kartları nvidia-smi'den türetilir; ikisi de yoksa liste boş kalır.
type GPU struct {
	Name        string  `json:"name"`
	Vendor      string  `json:"vendor"` // amd | nvidia | intel
	BusyPercent float64 `json:"busy_percent"`
	VRAMUsedMB  uint64  `json:"vram_used_mb"`
	VRAMTotalMB uint64  `json:"vram_total_mb"`
	TempC       float64 `json:"temp_c"`
}

// Thermal, canlı sıcaklık/frekans okumaları (metriklere gömülür).
type cpuThermal struct {
	TempC   float64
	FreqMHz float64
}

var (
	nvCacheMu   sync.Mutex
	nvCache     []GPU
	nvCacheTime time.Time
)

// nvTTL, nvidia-smi'yi ne sıklıkta çağıracağımız. Her çağrı yeni bir süreç
// spawn ettiğinden (sistemi rahatsız etme ilkesi + maliyet) dashboard
// poll'undan (3 sn) çok daha seyrek tutulur; GPU kullanımının 20 sn
// çözünürlükte gösterilmesi bir gösterge paneli için fazlasıyla yeterli.
const nvTTL = 20 * time.Second

// gpus, tüm ekran kartlarını döner. AMD sysfs okuması bedava olduğundan her
// çağrıda tazedir; NVIDIA (nvidia-smi süreç spawn'ı) uzun süre önbelleklenir.
func gpus() []GPU {
	out := amdGPUs()

	nvCacheMu.Lock()
	if time.Since(nvCacheTime) >= nvTTL {
		nvCache = nvidiaGPUs()
		nvCacheTime = time.Now()
	}
	nv := nvCache
	nvCacheMu.Unlock()

	return append(out, nv...)
}

var radeonName = regexp.MustCompile(`Radeon[\w\s]*?\d{3,4}M?`)

// amdGPUs, amdgpu sürücülü kartları /sys/class/drm üzerinden okur.
func amdGPUs() []GPU {
	cards, _ := filepath.Glob("/sys/class/drm/card[0-9]/device")
	var out []GPU
	for _, dev := range cards {
		if driverOf(dev) != "amdgpu" {
			continue
		}
		busy, ok := readFloat(filepath.Join(dev, "gpu_busy_percent"))
		if !ok {
			continue // amdgpu ama metrik sunmuyor
		}
		g := GPU{Vendor: "amd", BusyPercent: busy, Name: amdName()}
		if used, ok := readUint(filepath.Join(dev, "mem_info_vram_used")); ok {
			g.VRAMUsedMB = used / 1024 / 1024
		}
		if total, ok := readUint(filepath.Join(dev, "mem_info_vram_total")); ok {
			g.VRAMTotalMB = total / 1024 / 1024
		}
		g.TempC = gpuHwmonTemp(dev)
		out = append(out, g)
	}
	return out
}

// amdName, AMD kartına okunaklı bir ad verir: CPU model dizesinde
// "Radeon 760M" gibi bir eşleşme varsa onu, yoksa jenerik adı kullanır.
func amdName() string {
	if m := radeonName.FindString(specs.CPUModel); m != "" {
		return "AMD " + strings.TrimSpace(m)
	}
	return "AMD Radeon (amdgpu)"
}

func gpuHwmonTemp(dev string) float64 {
	hs, _ := filepath.Glob(filepath.Join(dev, "hwmon", "hwmon*", "temp1_input"))
	for _, h := range hs {
		if v, ok := readFloat(h); ok {
			return round1(v / 1000)
		}
	}
	return 0
}

// nvidiaGPUs, nvidia-smi varsa NVIDIA kartlarını sorgular. Yoksa boş döner.
func nvidiaGPUs() []GPU {
	bin, err := exec.LookPath("nvidia-smi")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin,
		"--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
		"--format=csv,noheader,nounits")
	data, err := cmd.Output()
	if err != nil {
		return nil
	}
	var out []GPU
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ",")
		if len(f) < 5 {
			continue
		}
		g := GPU{Vendor: "nvidia", Name: strings.TrimSpace(f[0])}
		g.BusyPercent, _ = strconv.ParseFloat(strings.TrimSpace(f[1]), 64)
		u, _ := strconv.ParseUint(strings.TrimSpace(f[2]), 10, 64)
		t, _ := strconv.ParseUint(strings.TrimSpace(f[3]), 10, 64)
		g.VRAMUsedMB, g.VRAMTotalMB = u, t
		g.TempC, _ = strconv.ParseFloat(strings.TrimSpace(f[4]), 64)
		out = append(out, g)
	}
	return out
}

func driverOf(dev string) string {
	data, err := os.ReadFile(filepath.Join(dev, "uevent"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "DRIVER="); ok {
			return v
		}
	}
	return ""
}

// cpuTherm, CPU paket sıcaklığını (k10temp/coretemp/zenpower) ve ortalama
// çekirdek frekansını döner.
func cpuTherm() cpuThermal {
	var t cpuThermal
	t.TempC = cpuTemp()
	t.FreqMHz = cpuFreqMHz()
	return t
}

func cpuTemp() float64 {
	prio := map[string]int{"k10temp": 3, "coretemp": 3, "zenpower": 2, "acpitz": 1}
	best, bestP := 0.0, -1
	hs, _ := filepath.Glob("/sys/class/hwmon/hwmon*")
	for _, h := range hs {
		name := readFirstLine(filepath.Join(h, "name"))
		p, ok := prio[name]
		if !ok || p <= bestP {
			continue
		}
		if v, ok := readFloat(filepath.Join(h, "temp1_input")); ok {
			best, bestP = round1(v/1000), p
		}
	}
	return best
}

func cpuFreqMHz() float64 {
	fs, _ := filepath.Glob("/sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_cur_freq")
	var sum float64
	var n int
	for _, f := range fs {
		if v, ok := readFloat(f); ok {
			sum += v
			n++
		}
	}
	if n == 0 {
		return 0
	}
	return round1(sum / float64(n) / 1000) // kHz → MHz
}

func readFloat(path string) (float64, bool) {
	s := readFirstLine(path)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return v, err == nil
}

func readUint(path string) (uint64, bool) {
	s := strings.TrimSpace(readFirstLine(path))
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}
