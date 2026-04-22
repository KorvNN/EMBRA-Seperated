// EMBRA API istemcisi — backend tipleri ve fetch yardımcıları.
//
// Arayüz normalde Go binary'si tarafından aynı origin'de servis edilir
// (fetch "/api/..."). `next dev` (port 3000) ile geliştirme yaparken
// backend'e http://localhost:8080 üzerinden gidilir.

export const API_BASE =
  process.env.NEXT_PUBLIC_EMBRA_API ??
  (typeof window !== "undefined" && window.location.port === "3000"
    ? "http://localhost:8080"
    : "")

/* ---------- Tipler (internal/collector, rules, netmon, hardening) ---------- */

export type ProcessNode = {
  pid: number
  ppid: number
  name: string
  user: string
  state: string
  syscalls: Record<string, number>
  children: Record<string, ProcessNode>
}

export type Alert = {
  pid: number
  process: string
  user: string
  reason: string
  severity: string
  source: string // "profile" | "lolbin" | "baseline"
  syscalls: string[]
}

export type ThreatStatus = "clean" | "suspicious" | "malicious"

export type Connection = {
  pid: number
  comm: string
  dst_ip: string
  dst_port: number
  threat_status: ThreatStatus
  count: number
}

export type SuidFile = {
  path: string
  mode: string
  owner: string
  suid: boolean
  sgid: boolean
  suspicious: boolean
}

export type SSHFinding = {
  key: string
  value: string
  status: "ok" | "warning" | "critical"
  recommendation: string
}

export type OpenPort = {
  proto: string
  local_addr: string
  port: string
  process: string
  exposed: boolean
}

export type HardeningReport = {
  generated_at: string
  errors?: string[]
  suid_sgid: SuidFile[]
  ssh: { config_path: string; exists: boolean; findings: SSHFinding[] }
  open_ports: OpenPort[]
  summary: {
    suid_total: number
    suid_suspicious: number
    ssh_issues: number
    exposed_ports: number
  }
}

export type ActionResult = {
  success: boolean
  pid: number
  action: string
  message: string
}

// Timeline event'i (backend internal/event.Event).
export type EmbraEvent = {
  id: number
  time: string
  source: string
  type: string
  pid?: number
  ppid?: number
  comm?: string
  binary?: string
  user?: string
  container?: string
  severity?: string
  message?: string
  fields?: Record<string, string>
}

export type SystemReport = {
  specs: {
    hostname: string
    kernel: string
    arch: string
    cpu_model: string
    cpu_cores: number
    mem_total_kb: number
    os: string
  }
  metrics: {
    cpu_percent: number
    cpu_temp_c: number
    cpu_freq_mhz: number
    mem_used_kb: number
    mem_total_kb: number
    mem_percent: number
    swap_used_kb: number
    swap_total_kb: number
    load1: number
    load5: number
    load15: number
    procs_running: number
    procs_total: number
    uptime_sec: number
    gpus: Gpu[] | null
  }
}

export type Gpu = {
  name: string
  vendor: "amd" | "nvidia" | "intel"
  busy_percent: number
  vram_used_mb: number
  vram_total_mb: number
  temp_c: number
}

/* ---------- Severity yardımcıları ---------- */

export type Severity = "critical" | "high" | "medium" | "low"

export const severityColor: Record<Severity, string> = {
  critical: "var(--danger)",
  high: "var(--mango)",
  medium: "var(--gold)",
  low: "var(--blueberry-skin)",
}

export function normalizeSeverity(s: string | undefined): Severity {
  const v = (s ?? "").toLowerCase()
  return v === "critical" || v === "high" || v === "medium" ? (v as Severity) : "low"
}

// Rozetler için "renk %13 opak zemin + renk metin" stili (tasarımdaki desen).
export function sevStyle(sev: Severity) {
  const color = severityColor[sev]
  return { backgroundColor: `${colorMix(color)}`, color }
}

function colorMix(color: string) {
  return `color-mix(in oklab, ${color} 16%, transparent)`
}

const severityRank: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 }
const severityRisk: Record<Severity, number> = { low: 25, medium: 50, high: 74, critical: 92 }

export function maxSeverity(alerts: Alert[]): Severity | null {
  let max: Severity | null = null
  for (const a of alerts) {
    const s = normalizeSeverity(a.severity)
    if (max === null || severityRank[s] > severityRank[max]) max = s
  }
  return max
}

// Sürecin risk skoru + gerekçesi. Öncelik: alarm severity'si; alarm
// yoksa timeline'daki event severity'lerinden türetilir (kritik dosya
// erişimi, ptrace vb.); hiç sinyal yoksa 0.
export function riskInfo(
  alerts: Alert[],
  events: EmbraEvent[] = [],
): { score: number; reason: string } {
  const max = maxSeverity(alerts)
  if (max) return { score: severityRisk[max], reason: `${max} alarm mevcut` }

  let score = 0
  let reason = ""
  for (const e of events) {
    const s = (e.severity ?? "").toLowerCase()
    if (s === "critical" && score < 60) {
      score = 60
      reason = "kritik event (timeline)"
    } else if (s === "high" && score < 40) {
      score = 40
      reason = "yüksek önemli event (timeline)"
    } else if (s === "medium" && score < 20) {
      score = 20
      reason = "orta önemli event (timeline)"
    }
  }
  return score > 0 ? { score, reason } : { score: 0, reason: "alarm/sinyal yok" }
}

export function threatSeverity(status: ThreatStatus): Severity {
  return status === "malicious" ? "critical" : status === "suspicious" ? "medium" : "low"
}

/* ---------- Fetch yardımcıları ---------- */

async function get<T>(path: string): Promise<T> {
  const res = await fetch(API_BASE + path)
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.json()
}

export const getTree = async () => (await get<ProcessNode[] | null>("/api/tree")) ?? []
export const getAlerts = async () => (await get<Alert[] | null>("/api/alerts")) ?? []
export const getConnections = async () =>
  (await get<Connection[] | null>("/api/connections")) ?? []
export const getHardening = (refresh = false) =>
  get<HardeningReport>("/api/hardening" + (refresh ? "?refresh=1" : ""))

export const getSystem = () => get<SystemReport>("/api/system")

export const getEvents = async (
  params: { pid?: number; type?: string; source?: string; limit?: number } = {},
) => {
  const q = new URLSearchParams()
  if (params.pid != null) q.set("pid", String(params.pid))
  if (params.type) q.set("type", params.type)
  if (params.source) q.set("source", params.source)
  if (params.limit) q.set("limit", String(params.limit))
  const qs = q.toString()
  return (await get<EmbraEvent[] | null>("/api/events" + (qs ? `?${qs}` : ""))) ?? []
}

export async function postAction(
  action: "kill" | "suspend",
  pid: number,
  token: string,
): Promise<ActionResult> {
  const res = await fetch(`${API_BASE}/api/${action}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
    },
    body: JSON.stringify({ pid }),
  })
  try {
    return await res.json()
  } catch {
    return { success: false, pid, action, message: `HTTP ${res.status}` }
  }
}

// Token yalnız basılabilir ASCII olmalı; aksi halde fetch header'ı
// ByteString'e çeviremez (eski arayüzdeki erken doğrulama korunuyor).
export function validToken(token: string) {
  return /^[\x21-\x7e]+$/.test(token)
}

/* ---------- Ağaç yardımcıları ---------- */

export function flattenTree(roots: ProcessNode[]): Map<number, ProcessNode> {
  const map = new Map<number, ProcessNode>()
  const walk = (n: ProcessNode) => {
    map.set(n.pid, n)
    for (const c of Object.values(n.children ?? {})) walk(c)
  }
  for (const r of roots) walk(r)
  return map
}

export function isZombie(n: ProcessNode) {
  return (n.state ?? "").includes("Z")
}

export function sortedChildren(n: ProcessNode): ProcessNode[] {
  return Object.values(n.children ?? {}).sort((a, b) => a.pid - b.pid)
}

export function totalSyscalls(n: ProcessNode): number {
  return Object.values(n.syscalls ?? {}).reduce((s, c) => s + c, 0)
}

export function topSyscalls(n: ProcessNode, limit = 12): [string, number][] {
  return Object.entries(n.syscalls ?? {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
}
