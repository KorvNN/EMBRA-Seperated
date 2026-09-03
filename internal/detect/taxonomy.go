package detect

import (
	"strconv"
	"strings"

	"embra/internal/event"
)

// Category, bir Event tipini Sigma logsource kategorisine eşler. Kural bir
// kategori belirtmişse Engine yalnız uyan event'lerde değerlendirir; belirt-
// memişse (yerel güvenlik event'leri) jenerik alan eşleşmesiyle yakalanır.
func Category(evType string) string {
	switch evType {
	case event.TypeProcessExec:
		return "process_creation"
	case event.TypeProcessExit:
		return "process_termination"
	case event.TypeNetConnect:
		return "network_connection"
	case event.TypeFileOpen, event.TypeUnlink:
		return "file_event"
	default:
		return "" // ptrace/setid/bpf/mount... — standart kategori yok
	}
}

// Fields, bir Event'i Sigma kurallarının beklediği Sysmon-türevi alan adlarına
// eşler (Image, CommandLine, TargetFilename, DestinationIp...). Ayrıca ham
// Event alanlarını `embra.` ön ekiyle korur; böylece kendi yazdığımız Sigma
// kuralları yerel alanlara (embra.type, embra.request...) doğrudan erişir.
//
// Bu eşleme tespit motorunun kalbidir: kural formatı standarttır, onları
// bizim event modelimize bağlayan köprü budur.
func Fields(ev *event.Event) map[string]string {
	f := make(map[string]string, 12)
	set := func(k, v string) {
		if v != "" {
			f[k] = v
		}
	}

	// Süreç kimliği: binary path comm spoofing'e karşı asıl kimliktir.
	image := ev.Binary
	if image == "" {
		image = ev.Comm
	}
	set("Image", image)
	set("CommandLine", ev.Message)
	set("User", ev.User)
	if ev.PID != 0 {
		f["ProcessId"] = strconv.FormatUint(uint64(ev.PID), 10)
	}
	if ev.PPID != 0 {
		f["ParentProcessId"] = strconv.FormatUint(uint64(ev.PPID), 10)
	}

	// Kaynağa özgü alanlar → Sigma karşılıkları + ham korunur.
	for k, v := range ev.Fields {
		// Kimlik/novelty/scoring yalnız EMBRA karar ve teşhis metadata'sıdır.
		// Sigma içeriği bunlara bağlanmamalı; kurallar canonical event alanlarıyla
		// aynı sonucu üretmeye devam etmelidir.
		if scoringMetadata(k) {
			continue
		}
		switch k {
		case "path", "target":
			set("TargetFilename", v)
		case "dst_ip":
			set("DestinationIp", v)
		case "dst_port":
			set("DestinationPort", v)
		case "parent_binary":
			set("ParentImage", v)
		case "parent_cmdline":
			set("ParentCommandLine", v)
		}
		set("embra."+k, v)
	}
	set("embra.type", ev.Type)
	set("embra.comm", ev.Comm)
	set("embra.source", ev.Source)
	return f
}

func scoringMetadata(key string) bool {
	return key == "fp" || strings.HasPrefix(key, "fp_") ||
		strings.HasPrefix(key, "score_") ||
		strings.HasPrefix(key, "novelty") || strings.HasSuffix(key, "_severity") ||
		key == "candidate_key" || key == "veto_keys"
}
