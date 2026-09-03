// EMBRA API istemcisi — backend tipleri ve fetch yardımcıları.
//
// Arayüz Go binary'si tarafından aynı origin'de servis edilir (fetch "/api/...").
// Gerekirse NEXT_PUBLIC_EMBRA_API ile farklı bir origin'e yönlendirilebilir.

export const API_BASE = process.env.NEXT_PUBLIC_EMBRA_API ?? ""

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
  source: string // "profile" | "lolbin" | "baseline" | "sigma"
  syscalls: string[]
  time?: string // yalnız timeline kaynaklı (sigma) alarmlarda dolu
  fields?: Record<string, string> // kaynağa özgü detay (chain, rule_id…)
}

// Baseline anlık görüntüsü (internal/rules BaselineStatus).
export type BaselineProcess = {
  name: string
  syscalls: string[] | null
  approved?: string[] // kullanıcı onayıyla eklenenler
}

export type BaselineStatus = {
  enabled: boolean
  ready: boolean
  learning_elapsed_sec: number
  learning_total_sec: number
  finalized_at?: string
  persisted: boolean
  processes: BaselineProcess[] | null
}

export type NoveltyState = "normal" | "novel" | "learning" | "unknown" | "disabled" | "error"

export type NoveltyHealth = {
  status: "ok" | "disabled" | "error" | "corrupt"
  persisted: boolean
  pending: number
  queue_depth: number
  flush_errors: number
  queue_full: number
  evictions: number
  fingerprints: number
  behaviors: number
  error?: string
}

export type NoveltyFingerprint = {
  fp: string
  first_seen: string
  last_seen: string
}

export type NoveltyBehavior = {
  key: { fp: string; class: string; qualifier: string }
  first_seen: string
  last_seen: string
  count: number
  learned: boolean
  approved: boolean
  generations: number
  last_gen?: string
  last_qualifying_bucket?: number
  state: NoveltyState
}

export type NoveltyView = {
  health: NoveltyHealth
  fingerprints: NoveltyFingerprint[]
  behaviors: NoveltyBehavior[]
}

export type ThreatStatus = "clean" | "suspicious" | "malicious"

export type Connection = {
  pid: number
  comm: string
  dst_ip: string
  dst_port: number
  threat_status: ThreatStatus
  threat_note?: string
  count: number
  first_seen: string
  last_seen: string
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
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
}

// Anomali rozetleri: pastel zemin + aynı ton ailesinden koyu metin —
// dolu/parlak zeminler karta göre fazla sertti.
// Skala: kırmızı > turuncu > mavi > yeşil.
export const sevBadgeStyle: Record<Severity, { backgroundColor: string; color: string }> = {
  critical: { backgroundColor: "#fee2e2", color: "#b91c1c" },
  high: { backgroundColor: "#ffedd5", color: "#c2410c" },
  medium: { backgroundColor: "#dbeafe", color: "#1d4ed8" },
  low: { backgroundColor: "#dcfce7", color: "#15803d" },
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
// erişimi, ptrace vb.); hiç sinyal yoksa 0. Gerekçe, i18n sözlük anahtarı
// olarak döner (risk.*) — metni görüntü katmanı çevirir.
export type RiskReasonKey = "risk.alarm" | "risk.crit" | "risk.high" | "risk.med" | "risk.none"

// Risk skorunu severity'ye çevirir — Süreç Detayı rozeti ve gauge rengi
// AYNI eşiklerden beslenir ki "DÜŞÜK rozet + kırmızı bar" çelişkisi olmasın.
// Eşikler severityRisk (92/74/50/25) ve event skorlarıyla (60/40/20) hizalı.
export function riskSeverity(score: number): Severity {
  if (score >= 85) return "critical"
  if (score >= 60) return "high"
  if (score >= 35) return "medium"
  return "low"
}

export function riskInfo(
  alerts: Alert[],
  events: EmbraEvent[] = [],
): { score: number; reasonKey: RiskReasonKey; sev?: Severity } {
  const max = maxSeverity(alerts)
  if (max) return { score: severityRisk[max], reasonKey: "risk.alarm", sev: max }

  let score = 0
  let reasonKey: RiskReasonKey = "risk.none"
  for (const e of events) {
    const s = (e.severity ?? "").toLowerCase()
    if (s === "critical" && score < 60) {
      score = 60
      reasonKey = "risk.crit"
    } else if (s === "high" && score < 40) {
      score = 40
      reasonKey = "risk.high"
    } else if (s === "medium" && score < 20) {
      score = 20
      reasonKey = "risk.med"
    }
  }
  return { score, reasonKey }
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

export const getBaseline = () => get<BaselineStatus>("/api/baseline")

export const getNovelty = () => get<NoveltyView>("/api/novelty")

// Threat-intel feed durumu + lokal IP/domain sorgusu.
export type ThreatFeedSource = {
  name: string
  count: number
  error?: string
}
export type ThreatFeedStatus = {
  enabled: boolean
  urls: string[]
  sources?: ThreatFeedSource[]
  count: number
  domains?: number
  fetched_at?: string
  last_error?: string
}
export type ThreatReport = {
  total: number
  feed?: ThreatFeedStatus | null
}
export type ThreatLookup = {
  ip: string
  status: ThreatStatus | "error"
  note?: string
}
export const getThreat = () => get<ThreatReport>("/api/threat")
export const lookupThreat = (ip: string) =>
  get<ThreatLookup>(`/api/threat/lookup?ip=${encodeURIComponent(ip)}`)

// Davranış profili yönetim uçları tespit davranışını değiştirdiği için
// kill/suspend ile aynı token'ı ister.
async function postManaged(path: string, body: string, token: string): Promise<ActionResult> {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
    },
    body,
  })
  try {
    return await res.json()
  } catch {
    return { success: false, pid: 0, action: path, message: `HTTP ${res.status}` }
  }
}

// Kullanıcı onayı: syscall'ları sürecin normal profiline işler.
export const approveBaseline = (process: string, syscalls: string[], token: string) =>
  postManaged("/api/baseline/approve", JSON.stringify({ process, syscalls }), token)

// unapproveBaseline, daha önce onaylanmış syscall'ları geri çeker (yeniden
// sapma olarak raporlanır). approveBaseline ile aynı token'ı ister.
export const unapproveBaseline = (process: string, syscalls: string[], token: string) =>
  postManaged("/api/baseline/unapprove", JSON.stringify({ process, syscalls }), token)

// Dışa aktarılmış baseline.json içeriğini yükler.
// mode "replace": mevcut profiller değiştirilir; "add": yalnız olmayanlar eklenir.
export const importBaseline = (fileText: string, mode: "replace" | "add", token: string) =>
  postManaged(`/api/baseline/import?mode=${mode}`, fileText, token)

// Davranış profili motorunu açar/kapar (öğrenme + sapma tespiti).
export const setBaselineEnabled = (enabled: boolean, token: string) =>
  postManaged("/api/baseline/enable", JSON.stringify({ enabled }), token)

// Öğrenilmiş profilleri siler, öğrenmeyi yeniden başlatır (onaylar korunur).
export const resetBaseline = (token: string) => postManaged("/api/baseline/reset", "{}", token)

// Dışa aktarma indirme adresi (GET, token gerekmez — salt okunur).
export const baselineExportUrl = () => `${API_BASE}/api/baseline/export`

// clearAlerts, geçmiş anomalileri (alarm + yüksek/kritik event) timeline'dan siler.
export const clearAlerts = (token: string) => postManaged("/api/alerts/clear", "{}", token)

// Oto-tepki (auto-suspend) durumu ve aç/kapa.
export const getRespond = async () =>
  (await get<{ enabled: boolean }>("/api/respond")) ?? { enabled: false }

export const setRespondEnabled = (enabled: boolean, token: string) =>
  postManaged("/api/respond/enable", JSON.stringify({ enabled }), token)

export const approveNovelty = (
  fp: string,
  behaviorClass: string,
  qualifier: string,
  token: string,
) =>
  postManaged(
    "/api/novelty/approve",
    JSON.stringify({ fp, class: behaviorClass, qualifier }),
    token,
  )

export const resetNovelty = (token: string) => postManaged("/api/novelty/reset", "{}", token)

export const getEvents = async (
  params: { pid?: number; type?: string; source?: string; severity?: string; limit?: number } = {},
) => {
  const q = new URLSearchParams()
  if (params.pid != null) q.set("pid", String(params.pid))
  if (params.type) q.set("type", params.type)
  if (params.source) q.set("source", params.source)
  if (params.severity) q.set("severity", params.severity)
  if (params.limit) q.set("limit", String(params.limit))
  const qs = q.toString()
  return (await get<EmbraEvent[] | null>("/api/events" + (qs ? `?${qs}` : ""))) ?? []
}

// Alarm panelini besleyen event'ler iki gruptan gelir:
//   1. Kural/korelasyon alarmları (type=alert) — Sigma/baseline/lolbin/correlation.
//   2. Ham yüksek/kritik güvenlik olayları — ptrace, setuid→root, kernel modülü,
//      eBPF yükleme, ham soket, hassas dosya okuma, zararlı bağlantı… Bunlar tek
//      başına bir tespittir (severity taşır) ama tek event olduğundan type=alert
//      DEĞİLdir. "high/critical + type≠alert" tam olarak bu güvenlik olaylarına
//      denk gelir (exec/exit info'dur, elenir), o yüzden ayrı bir kaynağa gerek yok.
export const getTimelineAlerts = async (): Promise<Alert[]> => {
  const [alertEvents, critEvents, highEvents] = await Promise.all([
    getEvents({ type: "alert", limit: 200 }),
    getEvents({ severity: "critical", limit: 200 }),
    getEvents({ severity: "high", limit: 200 }),
  ])

  const seen = new Map<string, { alert: Alert; count: number }>()
  const add = (key: string, build: () => Alert) => {
    const cur = seen.get(key)
    if (cur) {
      cur.count++
      return
    }
    seen.set(key, { count: 1, alert: build() })
  }

  // 1. Kural/korelasyon alarmları. Aynı kural+PID tekrarları tek satıra iner.
  for (const ev of alertEvents) {
    add(`alert:${ev.fields?.rule_id ?? ev.message}:${ev.pid ?? 0}`, () => ({
      pid: ev.pid ?? 0,
      process: ev.comm ?? ev.binary ?? "?",
      user: ev.user ?? "?",
      reason: ev.message ?? "kural eşleşti",
      severity: ev.severity ?? "medium",
      source: ev.fields?.rule_id ? "sigma" : (ev.fields?.rule_source ?? "baseline"),
      // Baseline/lolbin alarmları tetikleyen syscall'ları fields'ta taşır —
      // "Baseline'a ekle" onayı bu listeyi gönderir.
      syscalls: ev.fields?.syscalls ? ev.fields.syscalls.split(",").filter(Boolean) : [],
      time: ev.time,
      fields: ev.fields,
    }))
  }

  // 2. Ham güvenlik olayları. type=alert olanlar (1'de sayıldı) elenir; kaynak
  //    olarak event tipi kullanılır (panelde [PTRACE], [SETID]… olarak görünür).
  for (const ev of [...critEvents, ...highEvents]) {
    if (ev.type === "alert") continue
    add(`sec:${ev.type}:${ev.pid ?? 0}:${ev.message}`, () => ({
      pid: ev.pid ?? 0,
      process: ev.comm ?? ev.binary ?? "?",
      user: ev.user ?? "?",
      reason: ev.message ?? ev.type,
      severity: ev.severity ?? "high",
      source: ev.type,
      syscalls: [],
      time: ev.time,
      fields: ev.fields,
    }))
  }

  return [...seen.values()].map(({ alert, count }) =>
    count > 1
      ? { ...alert, fields: { ...alert.fields, repeat_count: String(count) } }
      : alert,
  )
}

export async function postAction(
  action: "kill" | "suspend" | "resume",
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
