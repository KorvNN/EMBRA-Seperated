"use client"

import { useEffect, useState } from "react"
import { Terminal, Fingerprint, MousePointerClick, TriangleAlert, History, Maximize2 } from "lucide-react"
import {
  getEvents,
  isZombie,
  normalizeSeverity,
  riskInfo,
  riskSeverity,
  sevBadgeStyle,
  severityColor,
  sortedChildren,
  topSyscalls,
  totalSyscalls,
  type Alert,
  type EmbraEvent,
  type ProcessNode,
} from "@/lib/api"
import { eventColor, eventMessage, fmtTime, metaFor } from "@/lib/events"
import { syscallCategoryColor, syscallInfo, type SyscallCategory } from "@/lib/syscalls"
import { useI18n, sevKey, type TKey } from "@/lib/i18n"
import { NoveltyBadge } from "@/components/panels/novelty-badge"

// System Calls lejantında gösterilen kategoriler (senkron/sinyal/diğer
// hepsi nötr gridir; tek kalemde "diğer" olarak açıklanır).
const legendItems: { cat: SyscallCategory; key: TKey }[] = [
  { cat: "dosya", key: "cat.file" },
  { cat: "ağ", key: "cat.net" },
  { cat: "süreç", key: "cat.proc" },
  { cat: "bellek", key: "cat.mem" },
  { cat: "güvenlik", key: "cat.sec" },
  { cat: "diğer", key: "cat.other" },
]

function Timeline({ events }: { events: EmbraEvent[] | null }) {
  const { t } = useI18n()
  return (
    <div className="mt-4">
      <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
        <History className="size-3.5" aria-hidden />
        {t("ctx.timeline")}
      </h3>
      {events === null ? (
        <p className="text-[11px] text-muted-foreground">{t("common.loading")}</p>
      ) : events.length === 0 ? (
        <p className="text-[11px] text-muted-foreground">
          {t("ctx.noEvents")}
        </p>
      ) : (
        <ul className="space-y-1.5">
          {events.slice(0, 30).map((ev) => {
            const meta = metaFor(ev.type, t)
            const color = eventColor(ev)
            return (
              <li key={ev.id} className="flex items-start gap-2 text-[11px] leading-relaxed">
                <span className="shrink-0 pt-px font-mono text-[10px] text-muted-foreground">
                  {fmtTime(ev.time)}
                </span>
                <span
                  className="shrink-0 rounded px-1.5 py-0.5 text-[9px] font-semibold"
                  title={meta.desc}
                  style={{
                    backgroundColor: `color-mix(in oklab, ${color} 16%, transparent)`,
                    color,
                  }}
                >
                  {meta.label}
                </span>
                <NoveltyBadge
                  state={ev.fields?.novelty}
                  shadowSeverity={ev.fields?.shadow_severity}
                />
                <span className="min-w-0 break-all font-mono text-foreground/90">{eventMessage(ev, t)}</span>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

function RiskGauge({ value, reason }: { value: number; reason: string }) {
  const { t } = useI18n()
  const radius = 62
  const circ = Math.PI * radius // yarım daire
  const pct = Math.min(100, Math.max(0, value))
  const offset = circ - (pct / 100) * circ
  const color = severityColor[riskSeverity(pct)]

  return (
    <div className="mx-auto w-full max-w-[200px]">
      {/* Sayı + etiket yalnız SVG'nin üstüne biner; gerekçe metni normal
          akışta ALTINDA kalır (aynı konteynere çapalanınca üst üste
          biniyordu). */}
      <div className="relative">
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
            stroke={color}
            strokeWidth="12"
            strokeLinecap="round"
            strokeDasharray={circ}
            strokeDashoffset={offset}
            style={{ transition: "stroke-dashoffset 0.6s ease" }}
          />
        </svg>
        <div className="absolute inset-x-0 bottom-1 text-center">
          {/* Skor sayısı bar ile aynı rengi giyer (düşük=yeşil … kritik=kırmızı). */}
          <p className="font-mono text-3xl font-bold" style={{ color }}>
            {value}
          </p>
          <p className="text-[10px] uppercase tracking-widest text-muted-foreground">{t("ctx.risk")}</p>
        </div>
      </div>
      <p className="mt-1 text-center text-[10px] text-muted-foreground">{reason}</p>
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
  onDetail,
}: {
  pid: number | null
  node: ProcessNode | null
  alerts: Alert[]
  onDetail: () => void
}) {
  const { t } = useI18n()

  // Event'ler burada çekilir: hem zaman çizelgesi hem risk skoru kullanır.
  const [events, setEvents] = useState<EmbraEvent[] | null>(null)
  useEffect(() => {
    if (pid == null) {
      setEvents(null)
      return
    }
    let alive = true
    setEvents(null)
    const load = () =>
      getEvents({ pid, limit: 50 })
        .then((e) => alive && setEvents(e))
        .catch(() => alive && setEvents([]))
    load()
    const t = setInterval(load, 5000)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [pid])

  const risk = riskInfo(alerts, events ?? [])
  // Rozet ve gauge aynı kaynaktan: risk skoru → severity.
  const sev = riskSeverity(risk.score)

  return (
    <aside className="flex h-full flex-col overflow-y-auto scrollbar-thin rounded-2xl border border-border bg-card p-4">
      <div className="flex items-center gap-2">
        <Fingerprint className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("ctx.title")}</h2>
        {pid != null && (
          // Alarm yoksa da severity gösterilir (DÜŞÜK) — "izleniyor" gibi
          // ayrık bir durum etiketi kafa karıştırıyordu.
          <span
            className="ml-auto rounded-full px-2 py-0.5 text-[10px] font-semibold"
            style={sevBadgeStyle[sev]}
          >
            {t(sevKey(sev))}
          </span>
        )}
      </div>

      {pid == null && (
        <div className="mt-8 flex flex-col items-center gap-3 text-center">
          <MousePointerClick className="size-8 text-muted-foreground" aria-hidden />
          <p className="text-xs leading-relaxed text-muted-foreground">
            {t("ctx.pick")}
          </p>
        </div>
      )}

      {pid != null && node == null && (
        <div className="mt-8 flex flex-col items-center gap-3 text-center">
          <TriangleAlert className="size-8 text-muted-foreground" aria-hidden />
          <p className="text-xs leading-relaxed text-muted-foreground">
            {t("ctx.gone", { pid })}
          </p>
        </div>
      )}

      {node && (
        <>
          <div className="mt-4 rounded-xl border border-border bg-background/50 p-3">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <p className="font-mono text-sm font-semibold text-foreground">
                  {node.name}
                  {isZombie(node) && (
                    <span className="ml-2 rounded-full bg-destructive/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-destructive">
                      {t("tree.zombieTag")}
                    </span>
                  )}
                </p>
                <p className="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">{node.state}</p>
              </div>
              <button
                type="button"
                onClick={onDetail}
                className="inline-flex shrink-0 items-center gap-1 rounded-md border border-border bg-background/60 px-2 py-1 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
                title={t("tree.detailTitle")}
              >
                <Maximize2 className="size-3" aria-hidden />
                {t("ctx.title")}
              </button>
            </div>
          </div>

          <div className="mt-4">
            <RiskGauge
              value={risk.score}
              reason={risk.sev ? t(risk.reasonKey, { sev: t(sevKey(risk.sev)) }) : t(risk.reasonKey)}
            />
          </div>

          <div className="mt-4">
            <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {t("ctx.meta")}
            </h3>
            <Row label="PID" value={String(node.pid)} />
            <Row label="PPID" value={String(node.ppid)} />
            <Row label={t("common.user")} value={node.user} />
            <Row label={t("modal.children")} value={String(sortedChildren(node).length)} />
            <Row label={t("modal.totalSyscall")} value={totalSyscalls(node).toLocaleString()} />
          </div>

          <div className="mt-4">
            <h3 className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {t("ctx.syscalls")}
            </h3>
            {/* Renk lejantı: hangi kategori hangi renk */}
            <div className="mb-2 flex flex-wrap gap-x-3 gap-y-1">
              {legendItems.map(({ cat, key }) => (
                <span key={cat} className="inline-flex items-center gap-1 text-[10px] text-muted-foreground">
                  <span
                    className="size-2 rounded-full"
                    style={{ backgroundColor: syscallCategoryColor[cat] }}
                  />
                  {t(key)}
                </span>
              ))}
            </div>
            {topSyscalls(node).length === 0 ? (
              <p className="text-[11px] text-muted-foreground">
                {t("ctx.noSyscalls")}
              </p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {topSyscalls(node).map(([sc, count]) => {
                  const info = syscallInfo(sc)
                  const chipColor = syscallCategoryColor[info.category]
                  return (
                    <span
                      key={sc}
                      title={info.desc ? `${sc} — ${info.desc} [${info.category}]` : sc}
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-background/60 px-2 py-1 font-mono text-[11px] text-foreground"
                      style={{ borderColor: `color-mix(in oklab, ${chipColor} 35%, var(--border))` }}
                    >
                      <Terminal className="size-3" style={{ color: chipColor }} aria-hidden />
                      {sc} <span className="text-muted-foreground">×{count}</span>
                    </span>
                  )
                })}
              </div>
            )}
          </div>

          <Timeline events={events} />
        </>
      )}

      {pid != null && alerts.length > 0 && (
        <div className="mt-4 rounded-xl border border-border bg-background/40 p-3">
          <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
            {t("ctx.procAlerts")}
          </h3>
          <ul className="space-y-2">
            {alerts.map((a, i) => {
              return (
                <li key={i} className="text-[11px] leading-relaxed text-muted-foreground">
                  <span
                    className="mr-1.5 rounded px-1.5 py-0.5 text-[10px] font-semibold"
                    style={sevBadgeStyle[normalizeSeverity(a.severity)]}
                  >
                    {a.source.toUpperCase()}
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
