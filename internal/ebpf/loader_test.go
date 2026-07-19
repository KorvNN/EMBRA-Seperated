package ebpf

import (
	"errors"
	"strings"
	"testing"
)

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
