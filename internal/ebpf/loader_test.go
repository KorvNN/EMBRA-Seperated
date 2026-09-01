package ebpf

import (
	"errors"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

func TestReadRingbufDropsSafeOnUnavailableMap(t *testing.T) {
	tests := []struct {
		name string
		objs *SyscallCounterObjects
	}{
		{name: "nil objects"},
		{name: "nil map", objs: &SyscallCounterObjects{}},
		{name: "lookup error", objs: &SyscallCounterObjects{
			SyscallCounterMaps: SyscallCounterMaps{RingbufDrops: &cebpf.Map{}},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proc, conn := ReadRingbufDrops(tt.objs)
			if proc != 0 || conn != 0 {
				t.Fatalf("kullanılamayan map için drop=(%d, %d), want=(0, 0)", proc, conn)
			}
		})
	}
}

func TestLoadAndAttachReturnsMemlockError(t *testing.T) {
	want := errors.New("izin yok")
	original := removeMemlock
	removeMemlock = func() error { return want }
	t.Cleanup(func() { removeMemlock = original })

	objs, links, manifest, err := LoadAndAttach()
	if objs != nil || links != nil {
		t.Fatalf("memlock hatasında kaynak döndü: objs=%v links=%v", objs, links)
	}
	if manifest != nil {
		t.Fatalf("memlock hatasında manifest döndü: %#v", manifest)
	}
	if !errors.Is(err, want) {
		t.Fatalf("sarılmış hata bekleniyordu: %v", err)
	}
	if !strings.Contains(err.Error(), "memlock") {
		t.Fatalf("hata bağlam içermiyor: %v", err)
	}
}

func TestBuildProbeManifest(t *testing.T) {
	fail := errors.New("tracepoint yok")
	specs := []probeSpec{
		{group: "sched", name: "ok", required: true},
		{group: "syscalls", name: "fail", required: false},
	}
	got := buildProbeManifest(specs, []error{nil, fail})
	if !got[0].Attached || !got[0].Required || got[0].Err != "" {
		t.Fatalf("başarılı probe yanlış: %#v", got[0])
	}
	if got[1].Attached || got[1].Required || got[1].Err != fail.Error() {
		t.Fatalf("başarısız probe yanlış: %#v", got[1])
	}
}

// Zorunlu probe ortada patlayınca LoadAndAttach erken döner ve results dilimi
// specs'ten kısadır; denenmemiş probe'lar attached=false, err="" olmalı (off-by-one).
func TestBuildProbeManifestPartialResults(t *testing.T) {
	fail := errors.New("zorunlu tracepoint yok")
	specs := []probeSpec{
		{group: "sched", name: "attached", required: true},
		{group: "raw_syscalls", name: "failed_required", required: true},
		{group: "syscalls", name: "never_tried", required: false},
	}
	// Yalnız ilk iki probe denendi (ikincisi patladı → döngü erken çıktı).
	got := buildProbeManifest(specs, []error{nil, fail})
	if len(got) != 3 {
		t.Fatalf("3 probe bekleniyordu, %d var", len(got))
	}
	if !got[0].Attached || got[0].Err != "" {
		t.Errorf("denenip başarılı probe yanlış: %#v", got[0])
	}
	if got[1].Attached || got[1].Err != fail.Error() {
		t.Errorf("denenip patlayan probe yanlış: %#v", got[1])
	}
	// Denenmemiş probe: attached=false ve HATA MESAJI OLMAMALI (yanlışlıkla
	// "başarısız" gibi görünmemeli).
	if got[2].Attached || got[2].Err != "" {
		t.Errorf("denenmemiş probe attached=false, err boş olmalı: %#v", got[2])
	}
}

func TestRockA0ProbeManifest(t *testing.T) {
	specs := securityProbeSpecs(&SyscallCounterObjects{})
	byName := make(map[string]probeSpec, len(specs))
	for _, spec := range specs {
		byName[spec.name] = spec
	}

	converted := []string{
		"mount", "umount", "unshare", "setns", "socket", "memfd_create",
		"unlink", "unlinkat", "rename", "renameat2", "openat",
	}
	for _, syscall := range converted {
		for _, phase := range []string{"sys_enter_", "sys_exit_"} {
			name := phase + syscall
			if _, ok := byName[name]; !ok {
				t.Errorf("mevcut probe dönüşümü manifestte yok: %s", name)
			}
		}
	}
	for _, syscall := range []string{"open", "openat2"} {
		for _, phase := range []string{"sys_enter_", "sys_exit_"} {
			name := phase + syscall
			spec, ok := byName[name]
			if !ok {
				t.Errorf("yeni kapsam manifestte yok: %s", name)
				continue
			}
			if syscall == "openat2" && spec.required {
				t.Errorf("openat2 opsiyonel olmalı: %s", name)
			}
		}
	}
}
