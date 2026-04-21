// internal/collector/execmon/secevents.go
//
// Güvenlik açısından ilginç syscall'ların (ptrace, setuid ailesi,
// kernel modülü, memfd_create) ham BPF kayıtlarını event'e çevirir.
// Kernel tarafı bu çağrıları zaten seyrekleştirip filtreler; burada
// yalnız insan-okur mesaj ve severity kararı verilir.
package execmon

import (
	"strconv"

	"embra/internal/event"
)

// ptrace istek kodları — kernel'daki tp_ptrace filtresiyle aynı küme.
var ptraceRequests = map[uint32]string{
	4:      "POKETEXT",
	5:      "POKEDATA",
	6:      "POKEUSR",
	13:     "SETREGS",
	16:     "ATTACH",
	0x4205: "SETREGSET",
	0x4206: "SEIZE",
}

func ptraceEvent(pe *procEvent) *event.Event {
	req, ok := ptraceRequests[pe.Aux]
	if !ok {
		req = "REQ_" + strconv.FormatUint(uint64(pe.Aux), 10)
	}
	ev := event.New(event.SourceEmbra, event.TypePtrace)
	// Belleğe/register'a yazma = injection şüphesi; attach/seize = başka
	// süreci ele geçirme (debugger'lar da yapar, o yüzden critical değil).
	switch pe.Aux {
	case 16, 0x4206:
		ev.Severity = "high"
	default:
		ev.Severity = "critical"
	}
	target := strconv.FormatUint(uint64(pe.Aux2), 10)
	ev.Message = "ptrace " + req + " → pid " + target
	ev.Fields = map[string]string{"request": req, "target_pid": target}
	return ev
}

var setidVariants = [...]string{"setuid", "setreuid", "setresuid"}

func setidEvent(pe *procEvent) *event.Event {
	// -1 "değiştirme" demektir (setreuid/setresuid'de yaygın) — olay yok.
	if pe.Aux == ^uint32(0) {
		return nil
	}
	variant := "setuid"
	if int(pe.Aux2) < len(setidVariants) {
		variant = setidVariants[pe.Aux2]
	}
	ev := event.New(event.SourceEmbra, event.TypeSetID)
	from := strconv.FormatUint(uint64(pe.UID), 10)
	to := strconv.FormatUint(uint64(pe.Aux), 10)
	switch {
	case pe.UID != 0 && pe.Aux == 0:
		ev.Severity = "critical" // root olmayan root olmaya çalışıyor
	case pe.UID == 0 && pe.Aux == 0:
		ev.Severity = "medium" // root kimliğini yeniden kuruyor (su/sudo)
	case pe.UID == 0:
		ev.Severity = "info" // yetki bırakma — daemon'larda normal
	default:
		ev.Severity = "low"
	}
	ev.Message = "uid " + from + " → " + to + " (" + variant + ")"
	ev.Fields = map[string]string{"variant": variant, "target_uid": to}
	return ev
}

func moduleEvent(pe *procEvent) *event.Event {
	variant := "init_module"
	if pe.Aux == 1 {
		variant = "finit_module"
	}
	ev := event.New(event.SourceEmbra, event.TypeModule)
	ev.Severity = "high"
	ev.Message = "kernel modülü yükleme (" + variant + ")"
	ev.Fields = map[string]string{"variant": variant}
	return ev
}

func memfdEvent(pe *procEvent, name string) *event.Event {
	// Wayland/tarayıcılar memfd'yi meşru ve sık kullanır; bu yüzden
	// severity info'dur — korelasyon katmanı memfd+exec zincirini
	// gördüğünde yükseltir (fileless yürütme).
	ev := event.New(event.SourceEmbra, event.TypeMemfd)
	ev.Severity = "info"
	ev.Message = "memfd_create: " + name
	ev.Fields = map[string]string{"name": name}
	return ev
}
