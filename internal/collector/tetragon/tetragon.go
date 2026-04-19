// internal/collector/tetragon/tetragon.go
//
// Tetragon adapter'ı. Tetragon'un JSON export dosyasını (tail -F gibi)
// izler, her satırı ortak event modeline çevirip bus'a basar.
//
// Tetragon bir runtime bağımlılığıdır: sisteme ayrı kurulur
// (--export-filename ile JSON export açık olmalı), EMBRA yalnızca bu
// dosya üzerinden konuşur. Dosya yoksa adapter sessizce bekler; Tetragon
// sonradan kurulursa/başlarsa otomatik bağlanır. Log rotasyonu (yeni
// inode) ve truncate desteklenir.
package tetragon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"sync"
	"time"

	"embra/internal/event"
)

// DefaultExportPath, Tetragon'un yaygın export dosyası konumudur.
const DefaultExportPath = "/var/log/tetragon/tetragon.log"

// Tailer, export dosyasını izleyen adapter'dır.
type Tailer struct {
	path    string
	publish func(*event.Event)
	cancel  context.CancelFunc
	users   sync.Map // uid (string) -> username önbelleği
}

// New, verilen export dosyası için bir Tailer oluşturur.
func New(path string, publish func(*event.Event)) *Tailer {
	return &Tailer{path: path, publish: publish}
}

// Start, izleme goroutine'ini başlatır.
func (t *Tailer) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	go t.run(ctx)
}

// Close, izlemeyi durdurur.
func (t *Tailer) Close() {
	if t.cancel != nil {
		t.cancel()
	}
}

// run, dosyayı takip eden ana döngüdür: dosya yoksa bekler, EOF'ta
// bekleyip devam eder, rotasyon/truncate görürse baştan açar.
func (t *Tailer) run(ctx context.Context) {
	var offset int64 = -1 // -1: ilk açılışta dosya sonuna atla (eski kayıtları basma)
	var pending []byte    // EOF'ta yarım kalan satır

	for ctx.Err() == nil {
		f, err := os.Open(t.path)
		if err != nil {
			sleepCtx(ctx, 2*time.Second)
			continue
		}
		openInfo, err := f.Stat()
		if err != nil {
			f.Close()
			sleepCtx(ctx, 2*time.Second)
			continue
		}
		if offset < 0 {
			offset = openInfo.Size()
		} else if offset > openInfo.Size() {
			offset = 0 // truncate/rotasyon: baştan oku
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			f.Close()
			offset = 0
			continue
		}

		r := bufio.NewReaderSize(f, 256*1024)
	read:
		for ctx.Err() == nil {
			line, err := r.ReadBytes('\n')
			offset += int64(len(line))
			switch {
			case err == nil:
				if len(pending) > 0 {
					line = append(pending, line...)
					pending = nil
				}
				t.handleLine(line)
			case err == io.EOF:
				pending = append(pending, line...)
				sleepCtx(ctx, 400*time.Millisecond)
				st, serr := os.Stat(t.path)
				if serr != nil || !os.SameFile(openInfo, st) {
					offset = 0 // dosya silindi/döndü: yenisini baştan oku
					break read
				}
				if st.Size() < offset {
					offset = 0 // truncate
					break read
				}
			default:
				break read
			}
		}
		f.Close()
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// handleLine, tek bir JSON satırını parse edip event olarak yayınlar.
func (t *Tailer) handleLine(line []byte) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	ev, err := parseLine(line)
	if err != nil || ev == nil {
		return // tanımadığımız event tipleri sessizce atlanır
	}
	if ev.User == "" && ev.Fields["uid"] != "" {
		ev.User = t.username(ev.Fields["uid"])
	}
	t.publish(ev)
}

// username, uid'yi kullanıcı adına çevirir (önbellekli).
func (t *Tailer) username(uid string) string {
	if v, ok := t.users.Load(uid); ok {
		return v.(string)
	}
	name := uid
	if u, err := user.LookupId(uid); err == nil {
		name = u.Username
	}
	t.users.Store(uid, name)
	return name
}

/* ---------- Tetragon JSON şeması (kullandığımız alt küme) ---------- */

type tProcess struct {
	PID       uint32 `json:"pid"`
	UID       uint32 `json:"uid"`
	Binary    string `json:"binary"`
	Arguments string `json:"arguments"`
	CWD       string `json:"cwd"`
	Docker    string `json:"docker"`
	Pod       *struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Container *struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"container"`
	} `json:"pod"`
}

type tLine struct {
	ProcessExec *struct {
		Process *tProcess `json:"process"`
		Parent  *tProcess `json:"parent"`
	} `json:"process_exec"`
	ProcessExit *struct {
		Process *tProcess `json:"process"`
		Parent  *tProcess `json:"parent"`
		Signal  string    `json:"signal"`
		Status  int       `json:"status"`
	} `json:"process_exit"`
	ProcessKprobe *struct {
		Process      *tProcess `json:"process"`
		Parent       *tProcess `json:"parent"`
		FunctionName string    `json:"function_name"`
		Action       string    `json:"action"`
		PolicyName   string    `json:"policy_name"`
	} `json:"process_kprobe"`
	Time time.Time `json:"time"`
}

// parseLine, bir export satırını ortak event modeline çevirir.
// Tanınmayan satırlar için (nil, nil) döner.
func parseLine(line []byte) (*event.Event, error) {
	var l tLine
	if err := json.Unmarshal(line, &l); err != nil {
		return nil, err
	}

	var (
		ev   *event.Event
		proc *tProcess
		par  *tProcess
	)
	switch {
	case l.ProcessExec != nil && l.ProcessExec.Process != nil:
		proc, par = l.ProcessExec.Process, l.ProcessExec.Parent
		ev = event.New(event.SourceTetragon, event.TypeProcessExec)
		ev.Severity = "info"
		ev.Message = truncate(proc.Binary+" "+proc.Arguments, 160)

	case l.ProcessExit != nil && l.ProcessExit.Process != nil:
		proc, par = l.ProcessExit.Process, l.ProcessExit.Parent
		ev = event.New(event.SourceTetragon, event.TypeProcessExit)
		ev.Severity = "info"
		if s := l.ProcessExit.Signal; s != "" {
			ev.Message = fmt.Sprintf("%s sinyalle sonlandı (%s)", proc.Binary, s)
		} else {
			ev.Message = fmt.Sprintf("%s çıktı (status %d)", proc.Binary, l.ProcessExit.Status)
		}

	case l.ProcessKprobe != nil && l.ProcessKprobe.Process != nil:
		k := l.ProcessKprobe
		proc, par = k.Process, k.Parent
		ev = event.New(event.SourceTetragon, event.TypeAlert)
		ev.Severity = kprobeSeverity(k.Action)
		ev.Message = fmt.Sprintf("Tetragon policy tetiklendi: %s (%s)", k.PolicyName, k.FunctionName)
		ev.Fields = map[string]string{
			"policy_name":   k.PolicyName,
			"function_name": k.FunctionName,
			"action":        k.Action,
		}

	default:
		return nil, nil
	}

	if !l.Time.IsZero() {
		ev.Time = l.Time
	}
	ev.PID = proc.PID
	ev.Comm = baseName(proc.Binary)
	ev.Binary = proc.Binary
	ev.Container = containerID(proc)
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	ev.Fields["uid"] = strconv.FormatUint(uint64(proc.UID), 10)
	if proc.CWD != "" {
		ev.Fields["cwd"] = proc.CWD
	}
	if proc.Arguments != "" {
		ev.Fields["arguments"] = proc.Arguments
	}
	if par != nil {
		ev.PPID = par.PID
		ev.Fields["parent_binary"] = par.Binary
	}
	return ev, nil
}

// kprobeSeverity, policy aksiyonunu önem derecesine çevirir: engelleme
// aksiyonları (SIGKILL/OVERRIDE) kritik, salt gözlem yüksek sayılır.
func kprobeSeverity(action string) string {
	switch action {
	case "KPROBE_ACTION_SIGKILL", "KPROBE_ACTION_OVERRIDE", "KPROBE_ACTION_NOTIFYENFORCER":
		return "critical"
	default:
		return "high"
	}
}

func containerID(p *tProcess) string {
	if p.Pod != nil && p.Pod.Container != nil && p.Pod.Container.ID != "" {
		return p.Pod.Container.ID
	}
	return p.Docker
}

func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
