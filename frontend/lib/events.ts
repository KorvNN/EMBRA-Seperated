// Timeline event'leri için ortak görsel yardımcılar — hem sağ paneldeki
// kısa zaman çizelgesi hem detay modal'ı bunları kullanır.

import type { Alert, EmbraEvent } from "@/lib/api"
import type { TKey } from "@/lib/i18n"

export type Translate = (key: TKey, vars?: Record<string, string | number>) => string

export const eventMeta: Record<string, { label: TKey; color: string; desc: TKey }> = {
  process_exec: { label: "evt.process_exec.label", color: "var(--event-exec)", desc: "evt.process_exec.desc" },
  process_exit: { label: "evt.process_exit.label", color: "var(--event-exit)", desc: "evt.process_exit.desc" },
  net_connect: { label: "evt.net_connect.label", color: "var(--gold)", desc: "evt.net_connect.desc" },
  file_open: { label: "evt.file_open.label", color: "var(--mango)", desc: "evt.file_open.desc" },
  ptrace: { label: "evt.ptrace.label", color: "var(--danger)", desc: "evt.ptrace.desc" },
  setid: { label: "evt.setid.label", color: "var(--event-priv)", desc: "evt.setid.desc" },
  kmod: { label: "evt.kmod.label", color: "var(--danger)", desc: "evt.kmod.desc" },
  memfd: { label: "evt.memfd.label", color: "var(--event-mem)", desc: "evt.memfd.desc" },
  bpf: { label: "evt.bpf.label", color: "var(--danger)", desc: "evt.bpf.desc" },
  setgid: { label: "evt.setgid.label", color: "var(--event-priv)", desc: "evt.setgid.desc" },
  mount: { label: "evt.mount.label", color: "var(--gold)", desc: "evt.mount.desc" },
  namespace: { label: "evt.namespace.label", color: "var(--gold)", desc: "evt.namespace.desc" },
  rawsock: { label: "evt.rawsock.label", color: "var(--danger)", desc: "evt.rawsock.desc" },
  unlink: { label: "evt.unlink.label", color: "var(--mango)", desc: "evt.unlink.desc" },
  mass_delete: { label: "evt.mass_delete.label", color: "var(--danger)", desc: "evt.mass_delete.desc" },
  dns_query: { label: "evt.dns_query.label", color: "var(--danger)", desc: "evt.dns_query.desc" },
  alert: { label: "evt.alert.label", color: "var(--danger)", desc: "evt.alert.desc" },
}

export function metaFor(type: string, t: Translate) {
  const meta = eventMeta[type]
  return meta
    ? { label: t(meta.label), color: meta.color, desc: t(meta.desc) }
    : { label: type, color: "var(--muted-foreground)", desc: "" }
}

function correlationMessage(name: string | undefined, t: Translate): string | undefined {
  const keys: Record<string, TKey> = {
    revshell: "evt.alert.correlation.revshell",
    fileless_exec: "evt.alert.correlation.fileless_exec",
    privesc_shell: "evt.alert.correlation.privesc_shell",
    rootkit_evasion: "evt.alert.correlation.rootkit_evasion",
    data_destruction: "evt.alert.correlation.data_destruction",
    cred_exfil: "evt.alert.correlation.cred_exfil",
    download_exec: "evt.alert.correlation.download_exec",
  }
  return name && keys[name] ? t(keys[name]) : undefined
}

function builtMessage(ev: EmbraEvent, t: Translate): string | undefined {
  const f = ev.fields ?? {}
  switch (ev.type) {
    case "process_exec":
      return ev.message
    case "process_exit": {
      if (!ev.comm) return undefined
      let line = t("evt.process_exit.message", { comm: ev.comm })
      if (f.exit_code !== undefined && f.exit_code !== "0") {
        line += t("evt.process_exit.code", { code: f.exit_code })
      }
      if (f.signal !== undefined) line += t("evt.process_exit.signal", { signal: f.signal })
      return line
    }
    case "file_open": {
      const access = f.access?.split("+")[0]
      const accessKeys: Record<string, TKey> = {
        read: "evt.file_open.access.read",
        write: "evt.file_open.access.write",
        "read-write": "evt.file_open.access.read-write",
      }
      if (!f.path || !access || !accessKeys[access]) return undefined
      return t("evt.file_open.message", { path: f.path, access: t(accessKeys[access]) })
    }
    case "ptrace":
      return f.request && f.target_pid
        ? t("evt.ptrace.message", { request: f.request, pid: f.target_pid })
        : undefined
    case "setid":
      return f.uid && f.target_uid && f.variant
        ? t("evt.setid.message", { from: f.uid, to: f.target_uid, variant: f.variant })
        : undefined
    case "setgid":
      return f.target_gid && f.variant
        ? t("evt.setgid.message", { to: f.target_gid, variant: f.variant })
        : undefined
    case "kmod": {
      if (!f.variant || !["init_module", "finit_module", "delete_module"].includes(f.variant)) return undefined
      const key = f.variant === "delete_module" ? "evt.kmod.removed" : "evt.kmod.loaded"
      const message = t(key, { variant: f.variant })
      return f.name ? `${message}: ${f.name}` : message
    }
    case "bpf":
      return f.cmd ? t("evt.bpf.message", { cmd: f.cmd }) : undefined
    case "memfd":
      return f.name ? t("evt.memfd.message", { name: f.name }) : undefined
    case "mount":
      return f.target && (f.op === "mount" || f.op === "umount")
        ? t(f.op === "mount" ? "evt.mount.mounted" : "evt.mount.unmounted", { target: f.target })
        : undefined
    case "namespace":
      return f.op && f.namespaces
        ? t("evt.namespace.message", { op: f.op, namespaces: f.namespaces })
        : undefined
    case "rawsock":
      return f.kind === "SOCK_RAW"
        ? t("evt.rawsock.sock_raw")
        : f.kind === "AF_PACKET"
          ? t("evt.rawsock.af_packet")
          : undefined
    case "unlink":
      return f.path && (f.op === "unlink" || f.op === "rename")
        ? t(f.op === "unlink" ? "evt.unlink.deleted" : "evt.unlink.renamed", { path: f.path })
        : undefined
    case "mass_delete":
      return f.ops ? t("evt.mass_delete.message", { ops: f.ops }) : undefined
    case "alert":
      if (f.rule_source === "correlation") return correlationMessage(f.correlation, t)
      if (f.rule_source === "auto_response") {
        if (!f.action || !f.reason || !f.result || f.action !== "auto_suspend") return undefined
        const failed = f.result === "başarısız" || f.result === "failed"
        const suspended = f.result === "donduruldu" || f.result === "suspended"
        if (!failed && !suspended) return undefined
        return t(failed ? "evt.alert.auto_response.failed" : "evt.alert.auto_response.suspended", {
          pid: ev.pid ?? "?",
          reason: correlationMessage(f.reason, t) ?? f.reason,
        })
      }
      return ev.message
    case "net_connect":
      return f.dst_ip ? `${f.dst_ip}:${f.dst_port ?? "?"} (${f.threat_status ?? "?"})` : undefined
    default:
      return undefined
  }
}

export function eventMessage(ev: EmbraEvent, t: Translate): string {
  const built = builtMessage(ev, t)
  let line = built ?? ev.message ?? ev.binary ?? ev.comm ?? "—"
  const outcome = ev.fields?.outcome
  if (built !== undefined && (outcome === "denied" || outcome === "failed")) {
    line += t(outcome === "denied" ? "evt.outcome.denied" : "evt.outcome.failed", {
      errno: ev.fields?.errno ?? "?",
    })
  }
  // Gürültü bastırıcı (internal/noise) pencerede yutulan tekrar sayısını
  // bir sonraki geçen olaya işler — feed'de görünür kalsın.
  if (ev.fields?.suppressed) {
    line += t("evt.suppressed", { count: ev.fields.suppressed })
  }
  return line
}

// Ham kernel event'inden türeyen alarmlarda source event tipini taşır;
// rules-engine alarmlarıysa ortak alert kurucusundan geçirilir.
export function alertMessage(alert: Alert, t: Translate): string {
  const type = alert.source !== "alert" && eventMeta[alert.source] ? alert.source : "alert"
  const message = eventMessage(
    {
      id: 0,
      time: alert.time ?? "",
      source: alert.source,
      type,
      pid: alert.pid,
      comm: alert.process,
      user: alert.user,
      severity: alert.severity,
      message: alert.reason,
      fields: alert.fields,
    },
    t,
  )
  return alert.fields?.repeat_count ? `${message} (×${alert.fields.repeat_count})` : message
}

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
