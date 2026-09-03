// internal/collector/execmon/execmon.go
//
// EMBRA'nın kendi process yaşam döngüsü collector'ı: eBPF ring
// buffer'ından exec/exit olaylarını okur ve timeline'a basar. Tetragon
// kurulu olmayan (standalone) makinelerde binary path + soyağacı
// görünürlüğünü bu modül sağlar.
package execmon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"embra/internal/event"
)

// procEvent, bpf/syscall_counter.c içindeki `struct embra_proc_event` ile
// birebir aynı bellek düzenine sahip olmalıdır (296 byte).
type procEvent struct {
	PID      uint32
	PPID     uint32
	UID      uint32
	Kind     uint32 // kind* sabitleri
	Aux      uint32 // open: flag'ler, exit: exit_code, ptrace: istek, setid: hedef uid
	Aux2     uint32 // ptrace: hedef pid, setid: varyant
	Comm     [16]byte
	Filename [256]byte
}

// securityEvent, C tarafındaki struct security_event ile birebir aynı
// bellek düzenindedir (304 byte). Proc_event ABI'sinden bağımsız tutulur.
type securityEvent struct {
	PID      uint32
	PPID     uint32
	UID      uint32
	Comm     [16]byte
	Kind     uint32
	Aux      uint32
	Aux2     uint32
	Outcome  uint8
	Pad      [3]byte
	Err      int32
	Filename [256]byte
}

const (
	outcomeSuccess = 0
	outcomeDenied  = 1
	outcomeFailed  = 2
)

const (
	kindExec    = 0
	kindExit    = 1
	kindOpen    = 2
	kindPtrace  = 3
	kindSetID   = 4
	kindModule  = 5
	kindMemfd   = 6
	kindBPF     = 7
	kindSetGID  = 8
	kindMount   = 9
	kindNS      = 10
	kindRawSock = 11
	kindUnlink  = 12
	kindMassDel = 13
)

// Monitor, ring buffer okuyucusunu yönetir.
type Monitor struct {
	rd         *ringbuf.Reader
	secRD      *ringbuf.Reader
	publish    func(*event.Event)
	identities *generationCache
	scorer     Scorer
	users      sync.Map // uid (string) -> kullanıcı adı önbelleği
	readErrs   atomic.Uint64
	decodeErrs atomic.Uint64
}

// Scorer, execmon'u novelty/scoring paketlerinden ayıran dar pre-publish
// kontratıdır. Implementasyon main tarafından enjekte edilir; nil geçilebilir.
type Scorer interface {
	Prepare(ev *event.Event, gen Generation)
}

type prepareInput struct {
	PID, PPID uint32
	Kind      uint32
	ExecPath  string
}

// New, verilen ring buffer map'i için bir Monitor oluşturur.
func New(procEvents, secEvents *ebpf.Map, publish func(*event.Event), scorer Scorer) (*Monitor, error) {
	rd, err := ringbuf.NewReader(procEvents)
	if err != nil {
		return nil, fmt.Errorf("ring buffer okuyucu oluşturulamadı: %w", err)
	}
	secRD, err := ringbuf.NewReader(secEvents)
	if err != nil {
		rd.Close()
		return nil, fmt.Errorf("güvenlik ring buffer okuyucusu oluşturulamadı: %w", err)
	}
	return &Monitor{
		rd:         rd,
		secRD:      secRD,
		publish:    publish,
		identities: newGenerationCache(procIdentityResolver{}, defaultGenerationCacheSize),
		scorer:     scorer,
	}, nil
}

// Run, ring buffer'ı sürekli okur. Close() çağrılana kadar bloklar.
func (m *Monitor) Run() {
	go m.runSecurity()
	for {
		record, err := m.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			m.readErrs.Add(1)
			continue
		}
		var pe procEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &pe); err != nil {
			m.decodeErrs.Add(1)
			continue
		}
		ev := m.prepare(prepareInput{
			PID: pe.PID, PPID: pe.PPID, Kind: pe.Kind,
			ExecPath: cString(pe.Filename[:]),
		}, func() *event.Event { return toEvent(&pe, m.username(pe.UID)) })
		if ev == nil {
			continue // izleme listesi dışında kalan open
		}
		m.publish(ev)
	}
}

func (m *Monitor) runSecurity() {
	for {
		record, err := m.secRD.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			m.readErrs.Add(1)
			continue
		}
		var se securityEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &se); err != nil {
			m.decodeErrs.Add(1)
			continue
		}
		ev := m.prepare(prepareInput{PID: se.PID, PPID: se.PPID, Kind: se.Kind},
			func() *event.Event { return toSecurityEvent(&se, m.username(se.UID)) })
		if ev != nil {
			m.publish(ev)
		}
	}
}

// Close, okuyucuyu kapatır ve Run()'ı sonlandırır.
func (m *Monitor) Close() error {
	err := m.rd.Close()
	if secErr := m.secRD.Close(); err == nil {
		err = secErr
	}
	return err
}

// Stats, userspace ring-buffer okuma ve çözümleme hata toplamlarını döndürür.
func (m *Monitor) Stats() (readErrs, decodeErrs uint64) {
	return m.readErrs.Load(), m.decodeErrs.Load()
}

// IdentityStats, fingerprint çözümünün shadow/aktivasyon ölçümlerini döndürür.
func (m *Monitor) IdentityStats() IdentityStats { return m.identities.Stats() }

// FingerprintStats, API gibi execmon paketine bağımlı olmaması gereken
// tüketiciler için kimlik sayaçlarını yalın tuple olarak sunar.
func (m *Monitor) FingerprintStats() (total, verified, mismatch, unverifiable, unknown, evictions uint64) {
	stats := m.IdentityStats()
	return stats.Total, stats.Verified, stats.Mismatch, stats.Unverifiable, stats.Unknown, stats.Evictions
}

// prepare, proc ve security ring reader'larının tek pre-publish hattıdır.
// Sıra normatiftir: self-suppression → event dönüşümü → generation/fp → scorer.
func (m *Monitor) prepare(input prepareInput, build func() *event.Event) *event.Event {
	if selfSuppressed(&procEvent{PID: input.PID, PPID: input.PPID, Kind: input.Kind}) {
		return nil
	}
	ev := build()
	if ev == nil {
		return nil
	}
	gen := m.enrichIdentity(ev, input.PID, input.Kind, input.ExecPath)
	if m.scorer != nil {
		m.scorer.Prepare(ev, gen)
	}
	return ev
}

// enrichIdentity, A1 generation cache'ini iki ring reader'a scoring'den
// bağımsız biçimde bağlar. A2 bu çağrıyı ortak prepare() yoluna taşıyacaktır.
func (m *Monitor) enrichIdentity(ev *event.Event, pid, kind uint32, execPath string) Generation {
	if m.identities == nil {
		return Generation{PID: pid, Fingerprint: unknownFingerprint}
	}
	if kind == kindExit {
		m.identities.RemoveExit(pid)
		return Generation{PID: pid, Fingerprint: unknownFingerprint}
	}
	var gen Generation
	if kind == kindExec {
		gen = m.identities.ObserveExec(pid, execPath)
	} else {
		gen = m.identities.Lookup(pid)
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	ev.Fields["fp"] = gen.Fingerprint
	if kind == kindExec && gen.Verification != "" {
		ev.Fields["fp_verification"] = string(gen.Verification)
	}
	return gen
}

// username, uid'yi kullanıcı adına çevirir (önbellekli).
func (m *Monitor) username(uid uint32) string {
	key := strconv.FormatUint(uint64(uid), 10)
	if v, ok := m.users.Load(key); ok {
		return v.(string)
	}
	name := key
	if u, err := user.LookupId(key); err == nil {
		name = u.Username
	}
	m.users.Store(key, name)
	return name
}

// cString, buffer'ı İLK NUL baytta keser. BPF tarafında
// bpf_probe_read_kernel_str yalnız string'i yazar; buffer'ın kalanı ring
// buffer'ın eski (rastgele) içeriğidir, bu yüzden TrimRight yeterli olmaz.
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// selfPID, EMBRA'nın kendi PID'i. Kendi yardımcı süreçlerimizi (ör. GPU
// metriği için spawn edilen nvidia-smi) event akışından eleriz — gözlem
// aracının kendi gürültüsünü raporlaması yanıltıcı olur.
var (
	selfPID  = uint32(os.Getpid())
	selfMu   sync.Mutex
	selfTree = map[uint32]bool{} // kendi alt-ağacımızdaki yardımcı pid'ler
)

// selfSuppressed, olayın EMBRA'nın kendi süreç alt-ağacına ait olup
// olmadığını GEÇİŞLİ olarak söyler: doğrudan çocuklarımız (ppid==selfPID)
// ve onların çocukları da elenir (ör. nvidia-smi kendi yardımcısını
// spawn ederse). Yardımcı çıktığında kayıttan düşülür (harita şişmez).
func selfSuppressed(pe *procEvent) bool {
	selfMu.Lock()
	defer selfMu.Unlock()
	self := pe.PID == selfPID || pe.PPID == selfPID || selfTree[pe.PID] || selfTree[pe.PPID]
	if self {
		if pe.Kind == kindExit {
			delete(selfTree, pe.PID)
		} else {
			selfTree[pe.PID] = true
		}
	}
	return self
}

// memfd throttle: tarayıcılar/Wayland force-refresh'te aynı süreçten kısa
// sürede yüzlerce memfd_create yapar. memfd info-seviyesi olduğundan sel
// akışı boğar; süreç başına pencerede tek olayla sınırlarız (görünürlük
// korunur, gürültü kesilir).
const memfdWindow = 3 * time.Second

var (
	memfdMu   sync.Mutex
	memfdSeen = map[uint32]time.Time{}
)

func memfdThrottled(pid uint32) bool {
	memfdMu.Lock()
	defer memfdMu.Unlock()
	now := time.Now()
	if last, ok := memfdSeen[pid]; ok && now.Sub(last) < memfdWindow {
		return true
	}
	// Harita şişmesini önle: büyüdüğünde eski kayıtları buda.
	if len(memfdSeen) > 512 {
		for p, t := range memfdSeen {
			if now.Sub(t) >= memfdWindow {
				delete(memfdSeen, p)
			}
		}
	}
	memfdSeen[pid] = now
	return false
}

// toEvent, ham BPF kaydını ortak event modeline çevirir. İzleme listesi
// dışında kalan open olayları için nil döner (event üretilmez).
func toEvent(pe *procEvent, username string) *event.Event {
	comm := cString(pe.Comm[:])
	path := cString(pe.Filename[:])

	var ev *event.Event
	switch pe.Kind {
	case kindExec:
		ev = event.New(event.SourceEmbra, event.TypeProcessExec)
		ev.Binary = path
		ev.Severity = "info"
		ev.Message = path
		// Komut satırı argümanları: exec anında /proc hâlâ taze —
		// en iyi çaba, süreç çoktan bittiyse sessizce boş kalır.
		if args := readCmdline(pe.PID); args != "" {
			ev.Message = args
		}
		// Ebeveyn kimliği (Sigma ParentImage/ParentCommandLine eşlemesi):
		// comm spoofing'e karşı asıl kimlik binary path'tir. En iyi çaba —
		// ebeveyn çoktan bittiyse alanlar boş kalır, kural eşleşmez.
		if pb := readExe(pe.PPID); pb != "" {
			ev.Fields = map[string]string{"parent_binary": pb}
			if pc := readCmdline(pe.PPID); pc != "" {
				ev.Fields["parent_cmdline"] = pc
			}
		}
	case kindExit:
		ev = event.New(event.SourceEmbra, event.TypeProcessExit)
		ev.Severity = "info"
		ev.Message = comm + " çıktı" + exitReason(pe.Aux)
	case kindOpen:
		ev = openEvent(securityFromProc(pe), path)
	case kindPtrace:
		ev = ptraceEvent(securityFromProc(pe))
	case kindSetID:
		ev = setidEvent(securityFromProc(pe))
	case kindModule:
		ev = moduleEvent(securityFromProc(pe), path)
	case kindMemfd:
		if memfdThrottled(pe.PID) {
			return nil
		}
		ev = memfdEvent(securityFromProc(pe), path)
	case kindBPF:
		ev = bpfEvent(securityFromProc(pe))
	case kindSetGID:
		ev = setgidEvent(securityFromProc(pe))
	case kindMount:
		ev = mountEvent(securityFromProc(pe), path)
	case kindNS:
		ev = nsEvent(securityFromProc(pe))
	case kindRawSock:
		ev = rawsockEvent(securityFromProc(pe))
	case kindUnlink:
		ev = unlinkEvent(securityFromProc(pe), path)
	case kindMassDel:
		ev = massDeleteEvent(pe)
	default:
		return nil
	}
	if ev == nil {
		return nil
	}

	ev.PID = pe.PID
	ev.PPID = pe.PPID
	ev.Comm = comm
	ev.User = username
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	// Exec/exit yaşam-döngüsü sıcak yollarına /proc okuması ekleme. Kalan
	// procEvent türleri filtrelenmiş, düşük frekanslı güvenlik sinyalleridir.
	// Kernel comm'u thread adı olabilir; süreç kimliğini /proc'tan düzeltip
	// farklı thread adını ayrı bağlam olarak koruruz.
	if pe.Kind != kindExec && pe.Kind != kindExit {
		if ev.Binary == "" {
			ev.Binary = readExe(pe.PID)
		}
		if processComm := readComm(pe.PID); processComm != "" && processComm != comm {
			ev.Comm = processComm
			ev.Fields["thread"] = comm
		}
	}
	ev.Fields["uid"] = strconv.FormatUint(uint64(pe.UID), 10)
	if pe.Kind == kindExit {
		ev.Fields["exit_code"] = strconv.FormatUint(uint64(pe.Aux>>8&0xff), 10)
		if signal := pe.Aux & 0x7f; signal != 0 {
			ev.Fields["signal"] = strconv.FormatUint(uint64(signal), 10)
		}
	}
	return ev
}

func securityFromProc(pe *procEvent) *securityEvent {
	se := &securityEvent{PID: pe.PID, PPID: pe.PPID, UID: pe.UID, Comm: pe.Comm,
		Kind: pe.Kind, Aux: pe.Aux, Aux2: pe.Aux2, Outcome: outcomeSuccess}
	se.Filename = pe.Filename
	return se
}

func toSecurityEvent(se *securityEvent, username string) *event.Event {
	path := cString(se.Filename[:])
	comm := cString(se.Comm[:])
	var ev *event.Event
	switch se.Kind {
	case kindPtrace:
		ev = ptraceEvent(se)
	case kindSetID:
		ev = setidEvent(se)
	case kindModule:
		ev = moduleEvent(se, "")
	case kindBPF:
		ev = bpfEvent(se)
	case kindSetGID:
		ev = setgidEvent(se)
	case kindOpen:
		ev = openEvent(se, path)
	case kindMount:
		ev = mountEvent(se, path)
	case kindNS:
		ev = nsEvent(se)
	case kindRawSock:
		ev = rawsockEvent(se)
	case kindMemfd:
		// Throttle outcome uygulanıp yayınlanmadan önceki mevcut konumundadır.
		if memfdThrottled(se.PID) {
			return nil
		}
		ev = memfdEvent(se, path)
	case kindUnlink:
		ev = unlinkEvent(se, path)
	default:
		return nil
	}
	if ev == nil {
		return nil
	}
	ev.PID, ev.PPID = se.PID, se.PPID
	ev.Comm, ev.User = comm, username
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	// Proc-ring güvenlik olaylarıyla aynı best-effort süreç kimliği: kernel
	// comm'u thread adıysa süreç comm'unu düzelt, özgün adı bağlamda koru.
	if ev.Binary == "" {
		ev.Binary = readExe(se.PID)
	}
	if processComm := readComm(se.PID); processComm != "" && processComm != comm {
		ev.Comm = processComm
		ev.Fields["thread"] = comm
	}
	ev.Fields["uid"] = strconv.FormatUint(uint64(se.UID), 10)
	ev.Fields["outcome"] = outcomeName(se.Outcome)
	ev.Fields["errno"] = strconv.FormatInt(int64(se.Err), 10)
	return ev
}

// exitReason, task->exit_code'u insan-okur eke çevirir: normal çıkışta
// durum kodu (code >> 8), sinyalle ölümde sinyal numarası düşük 7 bittedir.
func exitReason(code uint32) string {
	if sig := code & 0x7f; sig != 0 {
		return " (sinyal " + strconv.FormatUint(uint64(sig), 10) + ")"
	}
	if status := code >> 8 & 0xff; status != 0 {
		return " (kod " + strconv.FormatUint(uint64(status), 10) + ")"
	}
	return ""
}

// readExe, /proc/<pid>/exe sembolik bağını çözer (sürecin gerçek binary
// yolu). Süreç bittiyse ya da erişilemiyorsa boş döner.
func readExe(pid uint32) string {
	p, err := os.Readlink("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/exe")
	if err != nil {
		return ""
	}
	// Silinmiş binary'lerde kernel " (deleted)" ekler — yol kısmı yeter.
	return strings.TrimSuffix(p, " (deleted)")
}

// readComm, /proc/<pid>/comm'dan süreç (thread-group lideri) adını okur.
// Süreç bittiyse ya da erişilemiyorsa boş döner.
func readComm(pid uint32) string {
	raw, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// readCmdline, /proc/<pid>/cmdline'ı okuyup NUL ayraçlarını boşluğa çevirir.
func readCmdline(pid uint32) string {
	raw, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cmdline")
	if err != nil || len(raw) == 0 {
		return ""
	}
	raw = bytes.TrimRight(raw, "\x00")
	return string(bytes.ReplaceAll(raw, []byte{0}, []byte{' '}))
}
