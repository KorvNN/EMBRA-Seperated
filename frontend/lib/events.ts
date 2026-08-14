// Timeline event'leri için ortak görsel yardımcılar — hem sağ paneldeki
// kısa zaman çizelgesi hem detay modal'ı bunları kullanır.

import type { EmbraEvent } from "@/lib/api"

export const eventMeta: Record<string, { label: string; color: string; desc: string }> = {
  process_exec: {
    label: "EXEC",
    color: "var(--event-exec)",
    desc: "Yeni program çalıştırıldı",
  },
  process_exit: {
    label: "EXIT",
    color: "var(--event-exit)",
    desc: "Süreç sonlandı",
  },
  net_connect: {
    label: "NET",
    color: "var(--gold)",
    desc: "Dışa bağlantı denemesi",
  },
  file_open: {
    label: "DOSYA",
    color: "var(--mango)",
    desc: "Hassas dosyaya erişim",
  },
  ptrace: {
    label: "PTRACE",
    color: "var(--danger)",
    desc: "Başka sürece müdahale (debug/injection)",
  },
  setid: {
    label: "YETKİ",
    color: "var(--event-priv)",
    desc: "Kullanıcı kimliği değişimi",
  },
  kmod: {
    label: "KMOD",
    color: "var(--danger)",
    desc: "Kernel modülü yükleme",
  },
  memfd: {
    label: "MEMFD",
    color: "var(--event-mem)",
    desc: "Bellek-içi dosya (fileless teknikte kullanılabilir)",
  },
  bpf: {
    label: "BPF",
    color: "var(--danger)",
    desc: "eBPF programı yükleme (izleme aracını körleştirme riski)",
  },
  setgid: {
    label: "GRUP",
    color: "var(--event-priv)",
    desc: "Grup kimliği değişimi",
  },
  mount: {
    label: "MOUNT",
    color: "var(--gold)",
    desc: "Dosya sistemi bağlama/çözme (kaçış/gizleme)",
  },
  namespace: {
    label: "NS",
    color: "var(--gold)",
    desc: "Namespace manipülasyonu (sandbox/izolasyon)",
  },
  rawsock: {
    label: "HAM SOKET",
    color: "var(--danger)",
    desc: "Ham/paket soketi — trafik dinleme yeteneği",
  },
  unlink: {
    label: "SİLME",
    color: "var(--mango)",
    desc: "İzlenen yolda silme/yeniden adlandırma (anti-forensics)",
  },
  dns_query: {
    label: "DNS",
    color: "var(--danger)",
    desc: "Zararlı domain'e DNS sorgusu (threat-intel eşleşmesi)",
  },
  alert: {
    label: "ALARM",
    color: "var(--danger)",
    desc: "Kural motoru alarmı",
  },
}

export function metaFor(type: string) {
  return eventMeta[type] ?? { label: type, color: "var(--muted-foreground)", desc: "" }
}

export function eventLine(ev: EmbraEvent): string {
  let line =
    ev.type === "net_connect" && ev.fields?.dst_ip
      ? `${ev.fields.dst_ip}:${ev.fields.dst_port ?? "?"} (${ev.fields.threat_status ?? "?"})`
      : ev.message || ev.binary || ev.comm || "—"
  // Gürültü bastırıcı (internal/noise) pencerede yutulan tekrar sayısını
  // bir sonraki geçen olaya işler — feed'de görünür kalsın.
  if (ev.fields?.suppressed) line += `  (+${ev.fields.suppressed} tekrar bastırıldı)`
  return line
}

// Event rengi yalnız önem derecesinden gelir; tipi renk kararını etkilemez.
export function eventColor(ev: EmbraEvent): string {
  const sev = (ev.severity ?? "").toLowerCase()
  if (sev === "critical") return "var(--sev-critical)"
  if (sev === "high") return "var(--sev-high)"
  if (sev === "medium") return "var(--sev-medium)"
  if (sev === "low") return "var(--sev-low)"
  return "var(--muted-foreground)"
}

// Saat + milisaniye (kısa liste için).
export function fmtTime(t: string): string {
  const d = new Date(t)
  return d.toLocaleTimeString("tr-TR")
}

// Tam zaman damgası: tarih + saat + milisaniye (detay modal'ı için).
export function fmtTimestamp(t: string): string {
  const d = new Date(t)
  return (
    d.toLocaleDateString("tr-TR") +
    " " +
    d.toLocaleTimeString("tr-TR") +
    "." +
    String(d.getMilliseconds()).padStart(3, "0")
  )
}
