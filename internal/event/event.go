// internal/event/event.go
//
// Ortak event modeli. Kaynağı ne olursa olsun (kendi eBPF collector'ımız,
// Tetragon, Falco, hardening scanner...) her olay bu şablona normalize
// edilir; store ve korelasyon katmanı yalnızca bu tipi tanır.
//
// Alanların bir kısmı bugün boş kalır (Binary, Container gibi) — bunlar
// Tetragon/Falco entegrasyonuyla dolmaya başlayacağı için şablon baştan
// geniş tutulmuştur.
package event

import "time"

// Kaynak sabitleri (Event.Source).
const (
	SourceEmbra     = "embra"     // kendi eBPF collector'ımız + rules engine
	SourceTetragon  = "tetragon"  // Tetragon export (Faz 1)
	SourceFalco     = "falco"     // Falco alert çıkışı (Faz 2)
	SourceHardening = "hardening" // hardening scanner bulguları
)

// Tip sabitleri (Event.Type).
const (
	TypeNetConnect  = "net_connect"  // dışa doğru bağlantı denemesi
	TypeAlert       = "alert"        // kural/korelasyon motorunun ürettiği alarm
	TypeProcessExec = "process_exec" // process başlangıcı (Tetragon ile)
	TypeProcessExit = "process_exit" // process bitişi (Tetragon ile)
	TypeFileOpen    = "file_open"    // hassas dosyaya erişim (izleme listesi)
	TypePtrace      = "ptrace"       // müdahaleci ptrace (injection/debug)
	TypeSetID       = "setid"        // kimlik değiştirme (setuid ailesi)
	TypeModule      = "kmod"         // kernel modülü yükleme/kaldırma
	TypeMemfd       = "memfd"        // memfd_create (dosyasız yürütme)
	TypeBPF         = "bpf"          // bpf(BPF_PROG_LOAD) — eBPF programı yükleme
	TypeSetGID      = "setgid"       // grup kimliği değiştirme (setgid ailesi)
	TypeMount       = "mount"        // mount/umount (container kaçışı, gizleme)
	TypeNamespace   = "namespace"    // unshare/setns (namespace manipülasyonu)
	TypeRawSock     = "rawsock"      // ham/paket soketi (trafik dinleme)
	TypeUnlink      = "unlink"       // izlenen yolda silme/yeniden adlandırma
)

// Event, timeline'a yazılan tek bir olay kaydıdır.
type Event struct {
	ID        int64             `json:"id"`
	Time      time.Time         `json:"time"`
	Source    string            `json:"source"`
	Type      string            `json:"type"`
	PID       uint32            `json:"pid,omitempty"`
	PPID      uint32            `json:"ppid,omitempty"`
	Comm      string            `json:"comm,omitempty"`
	Binary    string            `json:"binary,omitempty"` // tam yol — comm spoofing'e karşı asıl kimlik
	User      string            `json:"user,omitempty"`
	Container string            `json:"container,omitempty"` // container/pod kimliği (Tetragon ile)
	Severity  string            `json:"severity,omitempty"`  // "info", "low", "medium", "high", "critical"
	Message   string            `json:"message,omitempty"`   // insan-okur tek satırlık özet
	Fields    map[string]string `json:"fields,omitempty"`    // kaynağa özgü ek alanlar (dst_ip, kural adı...)
}

// New, zaman damgası atanmış bir Event döndürür.
func New(source, typ string) *Event {
	return &Event{Time: time.Now(), Source: source, Type: typ}
}
