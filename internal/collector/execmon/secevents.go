// internal/collector/execmon/secevents.go
//
// Güvenlik açısından ilginç syscall'ların (ptrace, setuid ailesi,
// kernel modülü, memfd_create) ham BPF kayıtlarını event'e çevirir.
// Kernel tarafı bu çağrıları zaten seyrekleştirip filtreler; burada
// yalnız insan-okur mesaj ve severity kararı verilir.
package execmon

import (
	"strconv"
	"strings"

	"embra/internal/event"
	"embra/internal/severity"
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

func ptraceEvent(pe *securityEvent) *event.Event {
	req, ok := ptraceRequests[pe.Aux]
	if !ok {
		req = "REQ_" + strconv.FormatUint(uint64(pe.Aux), 10)
	}
	ev := event.New(event.SourceEmbra, event.TypePtrace)
	qualifier := "write"
	switch pe.Aux {
	case 16, 0x4206:
		qualifier = "attach"
	}
	target := strconv.FormatUint(uint64(pe.Aux2), 10)
	ev.Message = "ptrace " + req + " → pid " + target
	ev.Fields = map[string]string{"request": req, "target_pid": target, "technique": "T1055.008"}
	applyPolicy(ev, severity.ClassPtrace, qualifier, severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

var setidVariants = [...]string{"setuid", "setreuid", "setresuid"}

func setidEvent(pe *securityEvent) *event.Event {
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
	qualifier := "other"
	switch {
	case pe.UID != 0 && pe.Aux == 0:
		qualifier = "to_root"
	case pe.UID == 0 && pe.Aux == 0:
		qualifier = "reassert"
	case pe.UID == 0:
		qualifier = "drop"
	}
	ev.Message = "uid " + from + " → " + to + " (" + variant + ")"
	ev.Fields = map[string]string{"variant": variant, "target_uid": to}
	if pe.UID != 0 && pe.Aux == 0 {
		ev.Fields["technique"] = "T1548.001" // root olmayan → root: yetki yükseltme
	}
	applyPolicy(ev, severity.ClassSetID, qualifier, severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

func moduleEvent(pe *securityEvent, name string) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeModule)
	qualifier := "load"
	switch pe.Aux {
	case 2: // delete_module — kaldırma çoğunlukla iz silme
		qualifier = "delete"
		ev.Message = "kernel modülü kaldırma (delete_module)"
		ev.Fields = map[string]string{"variant": "delete_module"}
		if name != "" { // Eski proc_event yoluyla gelen kayıtlarla uyumluluk.
			ev.Message = "kernel modülü kaldırma (delete_module: " + name + ")"
			ev.Fields["name"] = name
		}
	case 1:
		ev.Message = "kernel modülü yükleme (finit_module)"
		ev.Fields = map[string]string{"variant": "finit_module"}
	default:
		ev.Message = "kernel modülü yükleme (init_module)"
		ev.Fields = map[string]string{"variant": "init_module"}
	}
	ev.Fields["technique"] = "T1547.006" // kernel modülü — kalıcılık/rootkit
	applyPolicy(ev, severity.ClassKmod, qualifier, severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

// bpfEvent: kernel tarafı yalnız BPF_PROG_LOAD'ı geçirir. Bir sürecin
// çekirdeğe eBPF programı yüklemesi, izleme araçlarını körleştiren
// rootkit'lerin (ör. TripleCross, ebpfkit) ilk adımıdır.
func bpfEvent(pe *securityEvent) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeBPF)
	ev.Message = "eBPF program yükleme (BPF_PROG_LOAD)"
	ev.Fields = map[string]string{"cmd": "BPF_PROG_LOAD", "technique": "T1014"}
	applyPolicy(ev, severity.ClassBPF, "prog_load", severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

var setgidVariants = [...]string{"setgid", "setregid", "setresgid"}

// setgidEvent: grup kimliği değişimi. setuid ailesinin gid karşılığı;
// sinyali daha zayıf olduğundan yalnız root grubuna (gid 0) geçiş öne çıkar.
func setgidEvent(pe *securityEvent) *event.Event {
	if pe.Aux == ^uint32(0) { // -1 = değişiklik yok
		return nil
	}
	variant := "setgid"
	if int(pe.Aux2) < len(setgidVariants) {
		variant = setgidVariants[pe.Aux2]
	}
	ev := event.New(event.SourceEmbra, event.TypeSetGID)
	to := strconv.FormatUint(uint64(pe.Aux), 10)
	qualifier := "other"
	switch {
	case pe.UID != 0 && pe.Aux == 0:
		qualifier = "to_root"
	case pe.Aux == 0:
		qualifier = "reassert"
	}
	ev.Message = "gid → " + to + " (" + variant + ")"
	ev.Fields = map[string]string{"variant": variant, "target_gid": to}
	if pe.UID != 0 && pe.Aux == 0 {
		ev.Fields["technique"] = "T1548.001"
	}
	applyPolicy(ev, severity.ClassSetGID, qualifier, severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

func outcomeName(outcome uint8) string {
	switch outcome {
	case outcomeDenied:
		return "denied"
	case outcomeFailed:
		return "failed"
	default:
		return "success"
	}
}

// outcomeForReturn, kernel finish_sec eşlemesinin test edilebilir Go aynasıdır.
func outcomeForReturn(ret int64) uint8 {
	if ret >= 0 {
		return outcomeSuccess
	}
	if ret == -1 || ret == -13 {
		return outcomeDenied
	}
	return outcomeFailed
}

func applyPolicy(ev *event.Event, class, qualifier string, ctx severity.Context, outcome uint8, errno int32) {
	level, ok := severity.Classify(class, qualifier, ctx, outcomeName(outcome))
	if !ok {
		ev.Severity = string(severity.Info)
		return
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	ev.Fields["severity_qualifier"] = qualifier
	if class == severity.ClassFileOpen {
		ev.Fields["severity_file_level"] = string(ctx.FileSeverity)
	}
	ev.Severity = string(level)
	switch outcome {
	case outcomeDenied:
		ev.Message += " — reddedildi (errno " + strconv.FormatInt(int64(errno), 10) + ")"
	case outcomeFailed:
		ev.Message += " — başarısız (errno " + strconv.FormatInt(int64(errno), 10) + ")"
	}
}

// mountEvent: dosya sistemi bağlama/çözme. Container kaçışı, overlay ile
// dosya gizleme, /proc üstüne bind-mount ile süreç saklama vektörleri.
func mountEvent(pe *securityEvent, target string) *event.Event {
	op := "mount"
	if pe.Aux == 1 {
		op = "umount"
	}
	ev := event.New(event.SourceEmbra, event.TypeMount)
	qualifier := "other"
	// systemd credential yenilemeleri ile sandbox pivot kurulumu olağan
	// mount gürültüsüdür; diğer hedeflerde kaçış/gizleme sinyalini koru.
	if strings.HasPrefix(target, "/run/credentials/") ||
		strings.HasPrefix(target, "/newroot/") ||
		strings.HasPrefix(target, "/oldroot/") {
		qualifier = "sandbox"
	}
	ev.Message = op + ": " + target
	ev.Fields = map[string]string{"op": op, "target": target, "technique": "T1611"}
	applyPolicy(ev, severity.ClassMount, qualifier, severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

// clone flag → namespace adı (aux'tan okunaklı liste kurmak için).
var nsBits = []struct {
	bit  uint32
	name string
}{
	{0x00020000, "mnt"},
	{0x02000000, "cgroup"},
	{0x04000000, "uts"},
	{0x08000000, "ipc"},
	{0x10000000, "user"},
	{0x20000000, "pid"},
	{0x40000000, "net"},
}

func nsNames(flags uint32) string {
	var parts []string
	for _, b := range nsBits {
		if flags&b.bit != 0 {
			parts = append(parts, b.name)
		}
	}
	if len(parts) == 0 {
		return "?"
	}
	return strings.Join(parts, ",")
}

// nsEvent: namespace oluşturma/katılma. Yeni user namespace = ayrıcalık
// yükseltme vektörü (yükseltilir); mnt/pid/net = sandbox veya gizleme.
func nsEvent(pe *securityEvent) *event.Event {
	op := "unshare"
	if pe.Aux2 == 1 {
		op = "setns"
	}
	ev := event.New(event.SourceEmbra, event.TypeNamespace)
	qualifier := "other"
	if pe.Aux&0x10000000 != 0 { // CLONE_NEWUSER
		qualifier = "newuser"
	}
	names := nsNames(pe.Aux)
	ev.Message = op + " (" + names + ")"
	ev.Fields = map[string]string{"op": op, "namespaces": names, "technique": "T1611"}
	applyPolicy(ev, severity.ClassNamespace, qualifier, severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

// rawsockEvent: AF_PACKET gerçek L2 paket erişimi sağlar; SOCK_RAW ise ping,
// ICMP ve DNS erişilebilirlik kontrolleri gibi meşru amaçlarla da sık kullanılır.
func rawsockEvent(pe *securityEvent) *event.Event {
	kind := "SOCK_RAW"
	qualifier := "sock_raw"
	message := "ham IP soketi (SOCK_RAW) açıldı"
	if pe.Aux == 17 { // AF_PACKET
		kind = "AF_PACKET"
		qualifier = "af_packet"
		message = "ham paket soketi (AF_PACKET) — paket dinleme yeteneği"
	}
	ev := event.New(event.SourceEmbra, event.TypeRawSock)
	ev.Message = message
	ev.Fields = map[string]string{"kind": kind, "technique": "T1040"}
	applyPolicy(ev, severity.ClassRawSock, qualifier, severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

// unlinkEvent: izlenen bir yolda silme/yeniden adlandırma. /var/log altında
// olması iz temizleme (anti-forensics), /etc altında config sabotajı şüphesi.
func unlinkEvent(pe *securityEvent, path string) *event.Event {
	op := "unlink"
	qualifier := "unlink"
	messageOp := "silme"
	if pe.Aux == 1 {
		op = "rename"
		qualifier = "rename"
		messageOp = "yeniden adlandırma"
	}
	ev := event.New(event.SourceEmbra, event.TypeUnlink)
	ev.Message = "izlenen yolda " + messageOp + ": " + path
	ev.Fields = map[string]string{"op": op, "path": path, "technique": "T1070"}
	applyPolicy(ev, severity.ClassUnlink, qualifier, severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

// massDeleteEvent: çekirdek hız sayacı bir sürecin kısa pencerede eşiği aşan
// sayıda dosya silmesi/yeniden adlandırmasını bildirdi — ransomware (dosyaları
// .enc'e rename) veya wiper (toplu silme) imzası. Meşru toplu işlemler de
// (rm -rf, derleme temizliği, yedek geri yükleme) bu deseni üretebilir; bu
// yüzden severity high, mesaj "olası" ve sayaç gösterilir — analist teyit eder.
func massDeleteEvent(pe *procEvent) *event.Event {
	ev := event.New(event.SourceEmbra, event.TypeMassDelete)
	ev.Severity = "high"
	count := strconv.FormatUint(uint64(pe.Aux), 10)
	ev.Message = "olası toplu dosya imhası/şifreleme (ransomware/wiper): " +
		count + "+ silme/yeniden adlandırma / birkaç saniye"
	ev.Fields = map[string]string{"ops": count, "technique": "T1485"}
	return ev
}

func memfdEvent(pe *securityEvent, name string) *event.Event {
	// Wayland/tarayıcılar memfd'yi meşru ve sık kullanır; bu yüzden
	// severity info'dur — korelasyon katmanı memfd+exec zincirini
	// gördüğünde yükseltir (fileless yürütme).
	ev := event.New(event.SourceEmbra, event.TypeMemfd)
	ev.Message = "memfd_create: " + name
	ev.Fields = map[string]string{"name": name, "technique": "T1620"}
	applyPolicy(ev, severity.ClassMemfd, "-", severity.Context{}, pe.Outcome, pe.Err)
	return ev
}

// openEvent, kernel'in kaba filtresinden geçen open ailesini userspace
// watchlist'inde sınıflandırır; kindOpen filtresi bilinçli olarak burada kalır.
func openEvent(pe *securityEvent, path string) *event.Event {
	qualifier, sev, ok := classifyOpenPolicy(path, pe.Aux)
	if !ok {
		return nil
	}
	ev := event.New(event.SourceEmbra, event.TypeFileOpen)
	access := accessLabel(pe.Aux)
	ev.Message = path + " (" + access + ")"
	ev.Fields = map[string]string{
		"path":   path,
		"access": access,
		"flags":  "0o" + strconv.FormatUint(uint64(pe.Aux), 8),
	}
	if tech := fileTechnique(path, writeIntent(pe.Aux)); tech != "" {
		ev.Fields["technique"] = tech
	}
	applyPolicy(ev, severity.ClassFileOpen, qualifier,
		severity.Context{FileSeverity: severity.Severity(sev)}, pe.Outcome, pe.Err)
	return ev
}
