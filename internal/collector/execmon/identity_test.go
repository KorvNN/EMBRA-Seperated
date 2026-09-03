package execmon

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sync"
	"testing"

	"embra/internal/event"
)

type fakeIdentityResolver struct {
	starts       map[uint32]uint64
	gens         map[uint32]Generation
	errs         map[uint32]error
	resolveCalls map[uint32]int
}

func newFakeIdentityResolver() *fakeIdentityResolver {
	return &fakeIdentityResolver{
		starts:       make(map[uint32]uint64),
		gens:         make(map[uint32]Generation),
		errs:         make(map[uint32]error),
		resolveCalls: make(map[uint32]int),
	}
}

func (f *fakeIdentityResolver) Resolve(pid uint32, execPath string) (Generation, error) {
	f.resolveCalls[pid]++
	if err := f.errs[pid]; err != nil {
		return Generation{}, err
	}
	gen, ok := f.gens[pid]
	if !ok {
		return Generation{}, errors.New("process yok")
	}
	if execPath == "" {
		gen.Verification = VerificationLate
	}
	return gen, nil
}

func (f *fakeIdentityResolver) StartTime(pid uint32) (uint64, error) {
	start, ok := f.starts[pid]
	if !ok {
		return 0, errors.New("process yok")
	}
	return start, nil
}

func fakeGeneration(pid uint32, start uint64, fp string) Generation {
	return Generation{
		PID:          pid,
		StartTime:    start,
		BinaryID:     "bin-" + fp,
		ContextID:    "mnt-" + fp,
		Fingerprint:  fp,
		Verification: VerificationVerified,
	}
}

func TestParseStartTimeHandlesComplexComm(t *testing.T) {
	stat := "321 (worker ) name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 424242"
	got, err := parseStartTime(stat)
	if err != nil || got != 424242 {
		t.Fatalf("starttime=%d err=%v", got, err)
	}
	for _, malformed := range []string{"", "1 no-paren", "1 (x) S 1 2"} {
		if _, err := parseStartTime(malformed); err == nil {
			t.Errorf("bozuk stat kabul edildi: %q", malformed)
		}
	}
}

func TestParseMountNamespace(t *testing.T) {
	if got, err := parseMountNamespace("mnt:[4026531840]"); err != nil || got != "4026531840" {
		t.Fatalf("mount namespace=%q err=%v", got, err)
	}
	for _, invalid := range []string{"", "pid:[1]", "mnt:[]", "mnt:[abc]"} {
		if _, err := parseMountNamespace(invalid); err == nil {
			t.Errorf("geçersiz namespace kabul edildi: %q", invalid)
		}
	}
}

func TestProcIdentityFingerprintFormatAndVerification(t *testing.T) {
	pid := uint32(os.Getpid())
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gen, err := (procIdentityResolver{}).Resolve(pid, exe)
	if err != nil {
		t.Fatalf("kimlik çözülemedi: %v", err)
	}
	if gen.Verification != VerificationVerified {
		t.Fatalf("exec path doğrulanmadı: %+v", gen)
	}
	if !regexp.MustCompile(`^[0-9]+:[0-9]+:-?[0-9]+@[0-9]+$`).MatchString(gen.Fingerprint) {
		t.Fatalf("fingerprint biçimi yanlış: %q", gen.Fingerprint)
	}
	if gen.StartTime == 0 || gen.BinaryID == "" || gen.ContextID == "" {
		t.Fatalf("generation eksik: %+v", gen)
	}
}

func TestProcIdentityRelativePathIsUnverifiableButUsable(t *testing.T) {
	gen, err := (procIdentityResolver{}).Resolve(uint32(os.Getpid()), "relative-binary")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Verification != VerificationUnverifiable || gen.Fingerprint == unknownFingerprint {
		t.Fatalf("relative path güvenli-taraf sonucu yanlış: %+v", gen)
	}
}

func TestProcIdentityDetectsExecPathInodeMismatch(t *testing.T) {
	gen, err := (procIdentityResolver{}).Resolve(uint32(os.Getpid()), "/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Verification != VerificationMismatch || gen.Fingerprint != unknownFingerprint {
		t.Fatalf("dev+inode mismatch yakalanmadı: %+v", gen)
	}
}

func TestGenerationCacheDetectsPIDReuse(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[77] = 100
	fake.gens[77] = fakeGeneration(77, 100, "fp-old")
	cache := newGenerationCache(fake, 8)
	if got := cache.ObserveExec(77, "/old"); got.Fingerprint != "fp-old" {
		t.Fatalf("ilk fp=%q", got.Fingerprint)
	}

	// Aynı PID artık farklı starttime/generation'a ait.
	fake.starts[77] = 200
	fake.gens[77] = fakeGeneration(77, 200, "fp-new")
	got := cache.Lookup(77)
	if got.Fingerprint != "fp-new" || got.StartTime != 200 {
		t.Fatalf("stale generation döndü: %+v", got)
	}
	if fake.resolveCalls[77] != 2 {
		t.Fatalf("PID reuse sonrası geç çözüm yapılmadı: %d", fake.resolveCalls[77])
	}
}

func TestGenerationCacheLateLookupAndNoNegativeCache(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[88] = 300
	fake.errs[88] = errors.New("geçici proc yarışı")
	cache := newGenerationCache(fake, 8)

	if got := cache.Lookup(88); got.Fingerprint != unknownFingerprint {
		t.Fatalf("ilk hata unknown olmalı: %+v", got)
	}
	delete(fake.errs, 88)
	fake.gens[88] = fakeGeneration(88, 300, "fp-late")
	if got := cache.Lookup(88); got.Fingerprint != "fp-late" || got.Verification != VerificationLate {
		t.Fatalf("negatif cache geç çözümü engelledi: %+v", got)
	}
	if fake.resolveCalls[88] != 2 || cache.Stats().Unknown != 1 {
		t.Fatalf("çağrı/sayaç yanlış: calls=%d stats=%+v", fake.resolveCalls[88], cache.Stats())
	}
}

func TestGenerationCacheExitCannotDeleteReusedPID(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[99] = 400
	fake.gens[99] = fakeGeneration(99, 400, "fp-current")
	cache := newGenerationCache(fake, 8)
	cache.ObserveExec(99, "/current")

	// Geç kalmış exit işlendiği anda PID başka generation'a ait görünüyor.
	fake.starts[99] = 401
	cache.RemoveExit(99)
	// Eski generation yeniden doğrulandığında kayıt hâlâ cache'te olmalı;
	// RemoveExit körlemesine PID ile silmemiştir.
	fake.starts[99] = 400
	if got := cache.Lookup(99); got.Fingerprint != "fp-current" {
		t.Fatalf("geç exit mevcut generation'ı sildi: %+v", got)
	}
	if fake.resolveCalls[99] != 1 {
		t.Fatalf("gereksiz yeniden çözüm: %d", fake.resolveCalls[99])
	}
}

func TestGenerationCacheLRUBound(t *testing.T) {
	fake := newFakeIdentityResolver()
	cache := newGenerationCache(fake, 2)
	for pid := uint32(1); pid <= 3; pid++ {
		fake.starts[pid] = uint64(pid)
		fake.gens[pid] = fakeGeneration(pid, uint64(pid), "fp-"+string(rune('0'+pid)))
		cache.ObserveExec(pid, "/bin/test")
	}
	if len(cache.entries) != 2 || cache.Stats().Evictions != 1 {
		t.Fatalf("LRU sınırı uygulanmadı: len=%d stats=%+v", len(cache.entries), cache.Stats())
	}
	if _, ok := cache.entries[1]; ok {
		t.Fatal("en eski PID eviction olmadı")
	}
}

func TestGenerationCacheConcurrentReaders(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[44] = 700
	fake.gens[44] = fakeGeneration(44, 700, "fp-concurrent")
	cache := newGenerationCache(fake, 8)
	cache.ObserveExec(44, "/bin/tool")

	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if got := cache.Lookup(44); got.Fingerprint != "fp-concurrent" {
					t.Errorf("eşzamanlı lookup fp=%q", got.Fingerprint)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestGenerationCacheMismatchCounterAndNoCache(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[55] = 500
	gen := fakeGeneration(55, 500, unknownFingerprint)
	gen.BinaryID, gen.ContextID = "", ""
	gen.Verification = VerificationMismatch
	fake.gens[55] = gen
	cache := newGenerationCache(fake, 8)

	got := cache.ObserveExec(55, "/stale")
	if got.Fingerprint != unknownFingerprint || cache.Stats().Mismatch != 1 {
		t.Fatalf("mismatch sonucu yanlış: gen=%+v stats=%+v", got, cache.Stats())
	}
	if _, ok := cache.entries[55]; ok {
		t.Fatal("mismatch negatif cache'e yazıldı")
	}
}

func TestGenerationCacheKernelThreadLikeUnknown(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[2] = 1
	fake.errs[2] = errors.New("exe magic link yok")
	cache := newGenerationCache(fake, 8)
	if got := cache.Lookup(2); got.Fingerprint != unknownFingerprint {
		t.Fatalf("kernel-thread benzeri PID unknown olmalı: %+v", got)
	}
	if len(cache.entries) != 0 {
		t.Fatal("unknown kimlik cache'e yazılmamalı")
	}
}

func TestDeletedBinaryStillHasFingerprint(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep bulunamadı")
	}
	raw, err := os.ReadFile(sleep)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "deleted-sleep")
	if err := os.WriteFile(path, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "10")
	if err := cmd.Start(); err != nil {
		t.Skipf("geçici binary çalıştırılamadı: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	gen, err := (procIdentityResolver{}).Resolve(uint32(cmd.Process.Pid), path)
	if err != nil {
		t.Fatalf("silinmiş binary kimliği çözülemedi: %v", err)
	}
	if gen.Fingerprint == unknownFingerprint || gen.BinaryID == "" {
		t.Fatalf("silinmiş binary fingerprint üretmedi: %+v", gen)
	}
	if gen.Verification != VerificationUnverifiable {
		t.Fatalf("silinmiş path unverifiable olmalı: %+v", gen)
	}
}

func TestShebangScriptInterpreterIsUnverifiableNotMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "script.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nsleep 10\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path)
	if err := cmd.Start(); err != nil {
		t.Skipf("shebang script çalıştırılamadı: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	gen, err := (procIdentityResolver{}).Resolve(uint32(cmd.Process.Pid), path)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Verification != VerificationUnverifiable {
		t.Fatalf("script/interpreter farkı mismatch olmamalı: %+v", gen)
	}
	if gen.Fingerprint == unknownFingerprint || gen.BinaryID == "" {
		t.Fatalf("yorumlayıcı fingerprint'i korunmadı: %+v", gen)
	}
}

func TestProcSelfFDExecUsesTargetProcessFD(t *testing.T) {
	binary, err := os.Open("/bin/sleep")
	if err != nil {
		t.Skipf("/bin/sleep açılamadı: %v", err)
	}
	defer binary.Close()
	other, err := os.Open("/dev/null")
	if err != nil {
		t.Skipf("/dev/null açılamadı: %v", err)
	}
	defer other.Close()

	cmd := exec.Command("/proc/self/fd/3", "10")
	cmd.ExtraFiles = []*os.File{binary, other}
	if err := cmd.Start(); err != nil {
		t.Skipf("fd üzerinden exec desteklenmiyor: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	gen, err := (procIdentityResolver{}).Resolve(uint32(cmd.Process.Pid), "/proc/self/fd/3")
	if err != nil {
		t.Fatal(err)
	}
	if gen.Verification == VerificationMismatch {
		t.Fatalf("proc fd exec meşru mismatch üretmemeli: %+v", gen)
	}
	if gen.Fingerprint == unknownFingerprint || gen.BinaryID == "" {
		t.Fatalf("fd ile çalıştırılan binary fingerprint'i korunmadı: %+v", gen)
	}

	// Aynı hedefte açık ama executable olmayan fd, magic-link yolunun post-exec
	// kararsızlığını temsil eder: inode farkı fingerprint'i çöpe atmamalıdır.
	unstable, err := (procIdentityResolver{}).Resolve(uint32(cmd.Process.Pid), "/proc/self/fd/4")
	if err != nil {
		t.Fatal(err)
	}
	if unstable.Verification != VerificationUnverifiable || unstable.Fingerprint == unknownFingerprint {
		t.Fatalf("yeniden kullanılan proc fd unverifiable olmalı: %+v", unstable)
	}
}

func TestExecVerificationPathMarksMagicFDPathsEphemeral(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{path: "/proc/self/fd/18", want: "/proc/42/fd/18"},
		{path: "/dev/fd/9", want: "/proc/42/fd/9"},
		{path: "/proc/123/fd/7", want: "/proc/42/root/proc/123/fd/7"},
	}
	for _, tt := range tests {
		got, ephemeral := execVerificationPath("/proc/42", tt.path)
		if got != tt.want || !ephemeral {
			t.Errorf("execVerificationPath(%q)=(%q,%v), beklenen (%q,true)",
				tt.path, got, ephemeral, tt.want)
		}
	}
	if got, ephemeral := execVerificationPath("/proc/42", "/usr/bin/bash"); got != "/proc/42/root/usr/bin/bash" || ephemeral {
		t.Fatalf("normal yol yanlış sınıflandı: (%q,%v)", got, ephemeral)
	}
}

func TestMonitorEnrichIdentityWritesFingerprint(t *testing.T) {
	fake := newFakeIdentityResolver()
	fake.starts[123] = 600
	fake.gens[123] = fakeGeneration(123, 600, "fp-event")
	m := &Monitor{identities: newGenerationCache(fake, 8)}
	ev := event.New(event.SourceEmbra, event.TypeProcessExec)

	gen := m.enrichIdentity(ev, 123, kindExec, "/bin/tool")
	if gen.Fingerprint != "fp-event" || ev.Fields["fp"] != "fp-event" {
		t.Fatalf("event fingerprint ile zenginleşmedi: gen=%+v fields=%+v", gen, ev.Fields)
	}
	if ev.Fields["fp_verification"] != string(VerificationVerified) {
		t.Fatalf("verification görünür değil: %+v", ev.Fields)
	}
}
