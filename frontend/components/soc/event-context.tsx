"use client"

import { useEffect, useState } from "react"
import { Terminal, Fingerprint, MousePointerClick, TriangleAlert, History } from "lucide-react"
import {
  getEvents,
  isZombie,
  maxSeverity,
  normalizeSeverity,
  riskScore,
  severityColor,
  sortedChildren,
  topSyscalls,
  totalSyscalls,
  type Alert,
  type EmbraEvent,
  type ProcessNode,
} from "@/lib/api"

// Event tipi → kısa etiket + renk (timeline rozetleri).
const eventMeta: Record<string, { label: string; color: string }> = {
  process_exec: { label: "EXEC", color: "var(--blueberry-skin)" },
  process_exit: { label: "EXIT", color: "var(--muted-foreground)" },
  net_connect: { label: "NET", color: "var(--gold)" },
  alert: { label: "ALARM", color: "var(--danger)" },
}

function eventLine(ev: EmbraEvent): string {
  if (ev.type === "net_connect" && ev.fields?.dst_ip)
    return `${ev.fields.dst_ip}:${ev.fields.dst_port ?? "?"} (${ev.fields.threat_status ?? "?"})`
  return ev.message || ev.binary || ev.comm || "—"
}

function Timeline({ pid }: { pid: number }) {
  const [events, setEvents] = useState<EmbraEvent[] | null>(null)

  useEffect(() => {
    let alive = true
    setEvents(null)
    const load = () =>
      getEvents({ pid, limit: 30 })
        .then((e) => alive && setEvents(e))
        .catch(() => alive && setEvents([]))
    load()
    const t = setInterval(load, 5000)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [pid])

  return (
    <div className="mt-4">
      <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
        <History className="size-3.5" aria-hidden />
        Zaman Çizelgesi
      </h3>
      {events === null ? (
        <p className="text-[11px] text-muted-foreground">Yükleniyor…</p>
      ) : events.length === 0 ? (
        <p className="text-[11px] text-muted-foreground">
          Bu PID için kayıtlı event yok (süreç EMBRA başlamadan önce açılmış olabilir).
        </p>
      ) : (
        <ul className="space-y-1.5">
          {events.map((ev) => {
            const meta = eventMeta[ev.type] ?? { label: ev.type, color: "var(--muted-foreground)" }
            return (
              <li key={ev.id} className="flex items-start gap-2 text-[11px] leading-relaxed">
                <span className="shrink-0 pt-px font-mono text-[10px] text-muted-foreground">
                  {new Date(ev.time).toLocaleTimeString("tr-TR")}
                </span>
                <span
                  className="shrink-0 rounded px-1.5 py-0.5 text-[9px] font-semibold"
                  style={{
                    backgroundColor: `color-mix(in oklab, ${meta.color} 16%, transparent)`,
                    color: meta.color,
                  }}
                >
                  {meta.label}
                </span>
                <span className="min-w-0 break-all font-mono text-foreground/90">{eventLine(ev)}</span>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

function RiskGauge({ value }: { value: number }) {
  const radius = 62
  const circ = Math.PI * radius // yarım daire
  const pct = Math.min(100, Math.max(0, value))
  const offset = circ - (pct / 100) * circ

  return (
    <div className="relative mx-auto w-full max-w-[200px]">
      <svg viewBox="0 0 160 92" className="w-full">
        <path
          d="M 18 82 A 62 62 0 0 1 142 82"
          fill="none"
          stroke="var(--secondary)"
          strokeWidth="12"
          strokeLinecap="round"
        />
        <path
          d="M 18 82 A 62 62 0 0 1 142 82"
          fill="none"
          stroke="var(--mango)"
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 0.6s ease", filter: "drop-shadow(0 0 6px rgba(194,65,12,0.3))" }}
        />
      </svg>
      <div className="absolute inset-x-0 bottom-1 text-center">
        <p className="font-mono text-3xl font-bold text-primary">{value}</p>
        <p className="text-[10px] uppercase tracking-widest text-muted-foreground">Risk Skoru</p>
      </div>
    </div>
  )
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-2 border-b border-border/60 py-2 text-xs last:border-0">
      <span className="shrink-0 text-muted-foreground">{label}</span>
      <span className="truncate font-mono text-foreground">{value}</span>
    </div>
  )
}

export function EventContext({
  pid,
  node,
  alerts,
}: {
  pid: number | null
  node: ProcessNode | null
  alerts: Alert[]
}) {
  const worst = maxSeverity(alerts)
  const sev = worst ?? "low"
  const color = severityColor[sev]

  return (
    <aside className="flex h-full flex-col overflow-y-auto scrollbar-thin rounded-2xl border border-border bg-card p-4">
      <div className="flex items-center gap-2">
        <Fingerprint className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">Süreç Detayı</h2>
        {pid != null && (
          <span
            className="ml-auto rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase"
            style={{ backgroundColor: `color-mix(in oklab, ${color} 16%, transparent)`, color }}
          >
            {worst ?? "izleniyor"}
          </span>
        )}
      </div>

      {pid == null && (
        <div className="mt-8 flex flex-col items-center gap-3 text-center">
          <MousePointerClick className="size-8 text-muted-foreground" aria-hidden />
          <p className="text-xs leading-relaxed text-muted-foreground">
            Process Tree, Anomaliler veya Genel Bakış üzerinden bir süreç seçin; kernel
            telemetrisinden gelen detayları burada görün.
          </p>
        </div>
      )}

      {pid != null && node == null && (
        <div className="mt-8 flex flex-col items-center gap-3 text-center">
          <TriangleAlert className="size-8 text-muted-foreground" aria-hidden />
          <p className="text-xs leading-relaxed text-muted-foreground">
            PID {pid} artık process tablosunda yok — süreç sonlanmış olabilir.
          </p>
        </div>
      )}

      {node && (
        <>
          <div className="mt-4 rounded-xl border border-border bg-background/50 p-3">
            <p className="font-mono text-sm font-semibold text-foreground">
              {node.name}
              {isZombie(node) && (
                <span className="ml-2 rounded-full bg-destructive/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-destructive">
                  Zombi
                </span>
              )}
            </p>
            <p className="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">{node.state}</p>
          </div>

          <div className="mt-4">
            <RiskGauge value={riskScore(alerts)} />
          </div>

          <div className="mt-4">
            <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              Süreç Metaverisi
            </h3>
            <Row label="PID" value={String(node.pid)} />
            <Row label="PPID" value={String(node.ppid)} />
            <Row label="Kullanıcı" value={node.user} />
            <Row label="Alt süreç" value={String(sortedChildren(node).length)} />
            <Row label="Toplam syscall" value={totalSyscalls(node).toLocaleString("tr-TR")} />
          </div>

          <div className="mt-4">
            <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              System Calls
            </h3>
            {topSyscalls(node).length === 0 ? (
              <p className="text-[11px] text-muted-foreground">
                Bu süreç için henüz syscall sayacı yok.
              </p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {topSyscalls(node).map(([sc, count]) => (
                  <span
                    key={sc}
                    className="inline-flex items-center gap-1 rounded-md border border-border bg-background/60 px-2 py-1 font-mono text-[11px] text-foreground"
                  >
                    <Terminal className="size-3 text-secondary-foreground/70" aria-hidden />
                    {sc} <span className="text-muted-foreground">×{count}</span>
                  </span>
                ))}
              </div>
            )}
          </div>

          <Timeline pid={node.pid} />
        </>
      )}

      {pid != null && alerts.length > 0 && (
        <div className="mt-4 rounded-xl border border-border bg-background/40 p-3">
          <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
            Bu Sürece Ait Alarmlar
          </h3>
          <ul className="space-y-2">
            {alerts.map((a, i) => {
              const c = severityColor[normalizeSeverity(a.severity)]
              return (
                <li key={i} className="text-[11px] leading-relaxed text-muted-foreground">
                  <span
                    className="mr-1.5 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
                    style={{ backgroundColor: `color-mix(in oklab, ${c} 16%, transparent)`, color: c }}
                  >
                    {a.source}
                  </span>
                  {a.reason}
                </li>
              )
            })}
          </ul>
        </div>
      )}
    </aside>
  )
}
