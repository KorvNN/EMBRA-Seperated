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
	"os/user"
	"strconv"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"embra/internal/event"
)

// procEvent, bpf/syscall_counter.c içindeki `struct embra_proc_event` ile
// birebir aynı bellek düzenine sahip olmalıdır (288 byte).
type procEvent struct {
	PID      uint32
	PPID     uint32
	UID      uint32
	Kind     uint32 // 0: exec, 1: exit
	Comm     [16]byte
	Filename [256]byte
}

const (
	kindExec = 0
	kindExit = 1
)

// Monitor, ring buffer okuyucusunu yönetir.
type Monitor struct {
	rd      *ringbuf.Reader
	publish func(*event.Event)
	users   sync.Map // uid (string) -> kullanıcı adı önbelleği
}

// New, verilen ring buffer map'i için bir Monitor oluşturur.
func New(procEvents *ebpf.Map, publish func(*event.Event)) (*Monitor, error) {
	rd, err := ringbuf.NewReader(procEvents)
	if err != nil {
		return nil, fmt.Errorf("ring buffer okuyucu oluşturulamadı: %w", err)
	}
	return &Monitor{rd: rd, publish: publish}, nil
}

// Run, ring buffer'ı sürekli okur. Close() çağrılana kadar bloklar.
func (m *Monitor) Run() {
	for {
		record, err := m.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		var pe procEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &pe); err != nil {
			continue
		}
		m.publish(toEvent(&pe, m.username(pe.UID)))
	}
}

// Close, okuyucuyu kapatır ve Run()'ı sonlandırır.
func (m *Monitor) Close() error { return m.rd.Close() }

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

// toEvent, ham BPF kaydını ortak event modeline çevirir.
func toEvent(pe *procEvent, username string) *event.Event {
	comm := cString(pe.Comm[:])
	binaryPath := cString(pe.Filename[:])

	var ev *event.Event
	if pe.Kind == kindExec {
		ev = event.New(event.SourceEmbra, event.TypeProcessExec)
		ev.Message = binaryPath
	} else {
		ev = event.New(event.SourceEmbra, event.TypeProcessExit)
		ev.Message = comm + " çıktı"
	}
	ev.PID = pe.PID
	ev.PPID = pe.PPID
	ev.Comm = comm
	ev.Binary = binaryPath
	ev.User = username
	ev.Severity = "info"
	ev.Fields = map[string]string{"uid": strconv.FormatUint(uint64(pe.UID), 10)}
	return ev
}
