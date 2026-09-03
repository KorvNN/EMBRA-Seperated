package execmon

import (
	"container/list"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

const (
	defaultGenerationCacheSize = 8192
	unknownFingerprint         = "unknown"
)

// Verification, exec tracepoint yolu ile /proc/<pid>/exe kimliğinin ne kadar
// güçlü doğrulanabildiğini belirtir. Yalnız gerçek dev+inode uyuşmazlığı
// mismatch'tir; relative/silinmiş/erişilemeyen event yolu unverifiable kalır.
type Verification string

const (
	VerificationVerified     Verification = "verified"
	VerificationUnverifiable Verification = "unverifiable"
	VerificationMismatch     Verification = "mismatch"
	VerificationLate         Verification = "late"
)

// Generation, PID reuse'dan bağımsız tek bir process yaşam-döngüsü ile o
// yaşam-döngüsünde çalışan binary parmak izini taşır.
type Generation struct {
	PID          uint32
	StartTime    uint64
	BinaryID     string
	ContextID    string
	Fingerprint  string
	Verification Verification
}

// IdentityStats, A1 kimlik çözümünün aktivasyon öncesi ölçülecek sayaçlarıdır.
type IdentityStats struct {
	Total        uint64 `json:"fp_total"`
	Verified     uint64 `json:"fp_verified"`
	Mismatch     uint64 `json:"fp_mismatch"`
	Unverifiable uint64 `json:"fp_unverifiable"`
	Unknown      uint64 `json:"fp_unknown"`
	Evictions    uint64 `json:"generation_evictions"`
}

type identityResolver interface {
	Resolve(pid uint32, execPath string) (Generation, error)
	StartTime(pid uint32) (uint64, error)
}

// procIdentityResolver, kimliği hedef sürecin kendi mount namespace görünümü
// üzerinden çözer. /proc/<pid>/exe magic link'i silinmiş binary için de inode'a
// erişebildiğinden path string'inden daha güçlüdür.
type procIdentityResolver struct{}

func (procIdentityResolver) Resolve(pid uint32, execPath string) (Generation, error) {
	start, err := readStartTime(pid)
	if err != nil {
		return Generation{}, err
	}

	proc := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	exeStat, err := statxPath(proc + "/exe")
	if err != nil {
		return Generation{}, fmt.Errorf("exe statx: %w", err)
	}
	if exeStat.Mask&(unix.STATX_INO|unix.STATX_CTIME) != unix.STATX_INO|unix.STATX_CTIME {
		return Generation{}, errors.New("exe statx inode/ctime döndürmedi")
	}

	mnt, err := os.Readlink(proc + "/ns/mnt")
	if err != nil {
		return Generation{}, fmt.Errorf("mount namespace: %w", err)
	}
	contextID, err := parseMountNamespace(mnt)
	if err != nil {
		return Generation{}, err
	}

	dev := unix.Mkdev(exeStat.Dev_major, exeStat.Dev_minor)
	ctimeNS := exeStat.Ctime.Sec*1_000_000_000 + int64(exeStat.Ctime.Nsec)
	binaryID := fmt.Sprintf("%d:%d:%d", dev, exeStat.Ino, ctimeNS)
	gen := Generation{
		PID:          pid,
		StartTime:    start,
		BinaryID:     binaryID,
		ContextID:    contextID,
		Fingerprint:  binaryID + "@" + contextID,
		Verification: VerificationLate,
	}

	// Geç hesaplamada karşılaştırılacak exec path yoktur. Exec event'inde ise
	// absolute yol hedef sürecin root görünümünden çözülerek dev+inode ile
	// doğrulanır; string/symlink farkları kimliği bozmaz.
	if execPath == "" {
		gen.Verification = VerificationLate
	} else if !filepath.IsAbs(execPath) {
		gen.Verification = VerificationUnverifiable
	} else {
		verificationPath, ephemeral := execVerificationPath(proc, execPath)
		pathStat, pathErr := statxPath(verificationPath)
		if pathErr != nil {
			gen.Verification = VerificationUnverifiable
		} else {
			pathDev := unix.Mkdev(pathStat.Dev_major, pathStat.Dev_minor)
			if pathDev != dev || pathStat.Ino != exeStat.Ino {
				// sched_process_exec bir shebang çalıştırmasında script yolunu,
				// /proc/<pid>/exe ise gerçek yorumlayıcıyı gösterebilir. Bu meşru
				// dev+inode farkı TOCTOU kanıtı değildir; güvenli-taraf biçimde
				// unverifiable sayılır ama yorumlayıcının fingerprint'i korunur.
				// /proc/*/fd ve /dev/fd magic-link yolları exec sonrasında
				// kapanabilir veya aynı fd numarası yeniden kullanılabilir. Post-exec
				// inode farkı bu yüzden TOCTOU kanıtı değildir. /proc/self ayrıca
				// resolver sürecini değil hedef PID'i gösterecek biçimde çözülür.
				if ephemeral || hasShebang(verificationPath) {
					gen.Verification = VerificationUnverifiable
				} else {
					gen.BinaryID = ""
					gen.ContextID = ""
					gen.Fingerprint = unknownFingerprint
					gen.Verification = VerificationMismatch
				}
			} else {
				gen.Verification = VerificationVerified
			}
		}
	}

	// PID, starttime okuması ile statx zinciri arasında yeniden kullanılabilir.
	// İkinci okuma bu durumda karışık-generation fingerprint yayınlanmasını
	// engeller. Re-exec starttime'ı değiştirmez; onu dev+inode kontrolü yakalar.
	endStart, err := readStartTime(pid)
	if err != nil || endStart != start {
		return Generation{}, errors.New("identity çözümü sırasında process generation değişti")
	}
	return gen, nil
}

// execVerificationPath, sched_process_exec filename'ini hedef sürecin mount
// görünümünde stat edilecek yola çevirir. /proc/self/fd ve /dev/fd hedefin
// magic link'idir; proc/root altında çözmek /proc/self'i EMBRA sürecine bağlar.
func execVerificationPath(proc, execPath string) (path string, ephemeral bool) {
	clean := filepath.Clean(execPath)
	if suffix, ok := strings.CutPrefix(clean, "/proc/self/fd/"); ok {
		return proc + "/fd/" + suffix, true
	}
	if suffix, ok := strings.CutPrefix(clean, "/dev/fd/"); ok {
		return proc + "/fd/" + suffix, true
	}
	return proc + "/root" + clean, isProcFDPath(clean)
}

func isProcFDPath(path string) bool {
	parts := strings.Split(filepath.Clean(path), "/")
	return len(parts) >= 5 && parts[1] == "proc" && parts[3] == "fd"
}

func hasShebang(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [2]byte
	if n, _ := f.Read(head[:]); n != len(head) {
		return false
	}
	return head == [2]byte{'#', '!'}
}

func (procIdentityResolver) StartTime(pid uint32) (uint64, error) {
	return readStartTime(pid)
}

func statxPath(path string) (*unix.Statx_t, error) {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BASIC_STATS, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func parseMountNamespace(link string) (string, error) {
	const prefix = "mnt:["
	if !strings.HasPrefix(link, prefix) || !strings.HasSuffix(link, "]") {
		return "", fmt.Errorf("geçersiz mount namespace: %q", link)
	}
	id := strings.TrimSuffix(strings.TrimPrefix(link, prefix), "]")
	if id == "" {
		return "", fmt.Errorf("boş mount namespace: %q", link)
	}
	if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return "", fmt.Errorf("geçersiz mount namespace id: %w", err)
	}
	return id, nil
}

// readStartTime, /proc/<pid>/stat alan 22'yi okur. comm alanı boşluk ve ')'
// içerebildiği için ilk değil son ')' sonrasındaki sabit alanlar ayrıştırılır.
func readStartTime(pid uint32) (uint64, error) {
	raw, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/stat")
	if err != nil {
		return 0, err
	}
	return parseStartTime(string(raw))
}

func parseStartTime(stat string) (uint64, error) {
	close := strings.LastIndexByte(stat, ')')
	if close < 0 {
		return 0, errors.New("proc stat comm kapanışı yok")
	}
	fields := strings.Fields(stat[close+1:])
	// fields[0] = stat alan 3 (state); alan 22 bu dilimde index 19'dur.
	if len(fields) <= 19 {
		return 0, errors.New("proc stat alan 22 yok")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("proc stat starttime: %w", err)
	}
	return start, nil
}

type generationEntry struct {
	gen Generation
	el  *list.Element
}

// generationCache, PID→generation eşlemesini starttime doğrulaması ve LRU
// üst sınırıyla tutar. Başarısız çözüm kalıcı negatif-cache oluşturmaz.
type generationCache struct {
	mu       sync.Mutex
	resolver identityResolver
	max      int
	entries  map[uint32]*generationEntry
	lru      *list.List // önde en yeni PID

	mismatch     atomic.Uint64
	total        atomic.Uint64
	verified     atomic.Uint64
	unverifiable atomic.Uint64
	unknown      atomic.Uint64
	evictions    atomic.Uint64
}

func newGenerationCache(resolver identityResolver, max int) *generationCache {
	if max <= 0 {
		max = defaultGenerationCacheSize
	}
	return &generationCache{
		resolver: resolver,
		max:      max,
		entries:  make(map[uint32]*generationEntry, max),
		lru:      list.New(),
	}
}

// ObserveExec, exec event'indeki path ile güçlü doğrulama yapar ve yalnız
// güvenilir/unverifiable ama çözümlenmiş fingerprint'i cache'e yazar.
func (c *generationCache) ObserveExec(pid uint32, execPath string) Generation {
	c.total.Add(1)
	gen, err := c.resolver.Resolve(pid, execPath)
	if err != nil {
		c.unknown.Add(1)
		return Generation{PID: pid, Fingerprint: unknownFingerprint}
	}
	switch gen.Verification {
	case VerificationVerified:
		c.verified.Add(1)
	case VerificationMismatch:
		c.mismatch.Add(1)
		return gen // mismatch kalıcı negatif-cache olmaz
	case VerificationUnverifiable:
		c.unverifiable.Add(1)
	}
	if gen.Fingerprint == "" || gen.Fingerprint == unknownFingerprint {
		c.unknown.Add(1)
		gen.Fingerprint = unknownFingerprint
		return gen
	}
	c.put(gen)
	return gen
}

// Lookup, her cache hit'inde starttime doğrular. PID reuse görülürse stale
// kayıt silinir ve mevcut süreç için geç hesaplama denenir.
func (c *generationCache) Lookup(pid uint32) Generation {
	start, err := c.resolver.StartTime(pid)
	if err == nil {
		c.mu.Lock()
		if entry, ok := c.entries[pid]; ok {
			if entry.gen.StartTime == start {
				c.lru.MoveToFront(entry.el)
				gen := entry.gen
				c.mu.Unlock()
				return gen
			}
			c.removeLocked(pid)
		}
		c.mu.Unlock()
	}

	gen, resolveErr := c.resolver.Resolve(pid, "")
	if resolveErr != nil || gen.Fingerprint == "" || gen.Fingerprint == unknownFingerprint {
		c.unknown.Add(1)
		return Generation{PID: pid, Fingerprint: unknownFingerprint}
	}
	c.put(gen)
	return gen
}

// RemoveExit, yalnız /proc'tan hâlâ okunabilen ve starttime'ı cache ile aynı
// generation'ı siler. Geç işlenen exit yeni PID generation'ını silemez.
func (c *generationCache) RemoveExit(pid uint32) {
	start, err := c.resolver.StartTime(pid)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.entries[pid]; ok && entry.gen.StartTime == start {
		c.removeLocked(pid)
	}
}

func (c *generationCache) put(gen Generation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.entries[gen.PID]; ok {
		entry.gen = gen
		c.lru.MoveToFront(entry.el)
		return
	}
	el := c.lru.PushFront(gen.PID)
	c.entries[gen.PID] = &generationEntry{gen: gen, el: el}
	for len(c.entries) > c.max {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		c.removeLocked(oldest.Value.(uint32))
		c.evictions.Add(1)
	}
}

func (c *generationCache) removeLocked(pid uint32) {
	if entry, ok := c.entries[pid]; ok {
		c.lru.Remove(entry.el)
		delete(c.entries, pid)
	}
}

func (c *generationCache) Stats() IdentityStats {
	return IdentityStats{
		Total:        c.total.Load(),
		Verified:     c.verified.Load(),
		Mismatch:     c.mismatch.Load(),
		Unverifiable: c.unverifiable.Load(),
		Unknown:      c.unknown.Load(),
		Evictions:    c.evictions.Load(),
	}
}
